//! A member of a cluster answers agents only while it is known to be up to date.

// tonic's `Status` is large, and its clients return it by value.
#![allow(clippy::result_large_err)]

mod support;

use std::{
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use tonic::{Code, Status, transport::Channel};
use velstra_proto::{
    AdoptRestoredStateRequest, FabricMark, HostSpec, NodeConfig, NodeRequest, SetConfigRequest,
    velstra_admin_client::VelstraAdminClient, velstra_control_client::VelstraControlClient,
    velstra_orchestrator_client::VelstraOrchestratorClient,
};

/// Longer than an election or a confirmation takes, also on a busy machine.
const PATIENCE: Duration = Duration::from_secs(20);

struct Cluster {
    ports: [u16; 9],
    dir: PathBuf,
    members: [Option<Child>; 3],
}

impl Cluster {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("velstra-readiness-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Self {
            ports: support::free_ports(),
            dir,
            members: [None, None, None],
        }
    }

    fn start(&mut self, member: usize) {
        let [raft, agent, admin] = [0, 3, 6].map(|role| self.ports[role + member]);
        let mut command = Command::new(env!("CARGO_BIN_EXE_velstra-controller"));
        command.args(["serve", "--node-id", &(member + 1).to_string()]);
        for (option, port) in [
            ("--raft-listen", raft),
            ("--listen", agent),
            ("--admin-listen", admin),
        ] {
            command.args([option, &format!("127.0.0.1:{port}")]);
        }
        command
            .arg("--raft-dir")
            .arg(self.dir.join(member.to_string()));
        if member == 0 {
            command.arg("--bootstrap");
            for (n, port) in self.ports[..3].iter().enumerate() {
                command.args(["--peer", &format!("{}=127.0.0.1:{port}", n + 1)]);
            }
        }
        command.stdout(Stdio::null()).stderr(Stdio::null());
        self.members[member] = Some(command.spawn().expect("spawn controller"));
    }

    fn kill(&mut self, member: usize) {
        if let Some(mut child) = self.members[member].take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn channel(&self, role: usize, member: usize) -> Channel {
        let port = self.ports[role + member];
        Channel::from_shared(format!("http://127.0.0.1:{port}"))
            .unwrap()
            .connect_lazy()
    }

    fn control(&self, member: usize) -> VelstraControlClient<Channel> {
        VelstraControlClient::new(self.channel(3, member))
    }

    async fn config(&self, member: usize, node: &str) -> Result<NodeConfig, Status> {
        let request = NodeRequest {
            node_id: node.into(),
        };
        let answer = self.control(member).get_config(request).await?;
        Ok(answer.into_inner())
    }

    /// Ask until there is a config, which must then carry a mark.
    async fn served(&self, member: usize) -> (NodeConfig, FabricMark) {
        let end = Instant::now() + PATIENCE;
        loop {
            match self.config(member, "h1").await {
                Ok(config) => {
                    let mark = config.mark.expect("a cluster member marks its configs");
                    return (config, mark);
                }
                Err(status) if Instant::now() > end => panic!("member {member}: {status}"),
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }

    /// Ask until the config is as `expected`.
    async fn serves(&self, member: usize, expected: impl Fn(&NodeConfig) -> bool) {
        let end = Instant::now() + PATIENCE;
        while !expected(&self.served(member).await.0) {
            assert!(
                Instant::now() < end,
                "member {member} serves something else"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Run a write on whichever member leads.
    async fn write<F>(&self, write: impl Fn(Channel) -> F)
    where
        F: Future<Output = Result<(), Status>>,
    {
        let end = Instant::now() + PATIENCE;
        while Instant::now() < end {
            for member in 0..3 {
                if write(self.channel(6, member)).await.is_ok() {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("no member took the write");
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        (0..3).for_each(|member| self.kill(member));
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn unavailable(answer: Result<NodeConfig, Status>) -> bool {
    answer.is_err_and(|status| status.code() == Code::Unavailable)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_answers_only_while_a_majority_confirms_its_state() {
    let mut cluster = Cluster::new();
    // Alone and without a leader: it knows nothing, and says so.
    cluster.start(1);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(unavailable(cluster.config(1, "h1").await));

    cluster.start(2);
    cluster.start(0);
    cluster
        .write(|channel| async move {
            let mut client = VelstraOrchestratorClient::new(channel);
            let host = HostSpec {
                id: "h1".into(),
                vtep: "10.0.0.1".into(),
                underlay_iface: "eth0".into(),
                underlay_mac: "02:00:00:00:00:01".into(),
                ..Default::default()
            };
            client.add_host(host).await.map(drop)
        })
        .await;
    let mut before = FabricMark::default();
    for member in 0..3 {
        let (config, mark) = cluster.served(member).await;
        assert!(config.overlay.is_some());
        assert!(!config.intentionally_empty);
        let unknown = cluster.config(member, "h2").await.unwrap_err();
        assert_eq!(unknown.code(), Code::NotFound);
        assert!(mark.cluster != 0, "no cluster ID");
        assert!(before.cluster == 0 || before.cluster == mark.cluster);
        before = FabricMark {
            index: before.index.max(mark.index),
            ..mark
        };
    }

    // An override reaches every member, and stays when its member is lost.
    let set = |drop_icmp: bool| {
        move |channel| async move {
            let config = drop_icmp.then(|| NodeConfig {
                drop_icmp: true,
                ..Default::default()
            });
            let (node_id, mut client) = ("h1".to_string(), VelstraAdminClient::new(channel));
            match config {
                Some(_) => {
                    client
                        .set_config(SetConfigRequest { node_id, config })
                        .await
                }
                None => client.delete_config(NodeRequest { node_id }).await,
            }
            .map(drop)
        }
    };
    cluster.write(set(true)).await;
    for member in 0..3 {
        cluster.serves(member, |config| config.drop_icmp).await;
    }
    cluster.kill(0);
    cluster.start(0);
    cluster.serves(0, |config| config.drop_icmp).await;
    cluster.write(set(false)).await;
    for member in 0..3 {
        cluster
            .serves(member, |config| config.overlay.is_some())
            .await;
    }

    // The majority goes. The survivor ends its streams and stops answering.
    let request = NodeRequest {
        node_id: "h1".into(),
    };
    let mut stream = cluster
        .control(1)
        .watch_config(request)
        .await
        .unwrap()
        .into_inner();
    assert!(stream.message().await.unwrap().is_some());
    cluster.kill(0);
    cluster.kill(2);
    let end = tokio::time::timeout(PATIENCE, stream.message())
        .await
        .expect("the survivor kept its stream open")
        .unwrap_err();
    assert_eq!(end.code(), Code::Unavailable);
    assert!(unavailable(cluster.config(1, "h1").await));

    // Restarted alone it has its old state on disk, and does not serve it.
    cluster.kill(1);
    cluster.start(1);
    let until = Instant::now() + Duration::from_secs(5);
    let mut answers = 0;
    while Instant::now() < until {
        match cluster.config(1, "h1").await {
            Ok(config) => panic!("served without a majority: {config:?}"),
            Err(status) if status.message().contains("not caught up") => answers += 1,
            Err(_) => {} // not listening yet
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(answers > 0, "the restarted member never came up");

    // With a majority it answers again, and its mark has not gone back.
    cluster.start(2);
    let (_, mark) = cluster.served(1).await;
    assert_eq!((mark.cluster, mark.epoch), (before.cluster, before.epoch));
    assert!(mark.index >= before.index, "{mark:?} after {before:?}");

    cluster
        .write(|channel| async move {
            let mut client = VelstraOrchestratorClient::new(channel);
            let request = AdoptRestoredStateRequest {};
            client.adopt_restored_state(request).await.map(drop)
        })
        .await;
    let end = Instant::now() + PATIENCE;
    while cluster.served(1).await.1.epoch <= before.epoch {
        assert!(Instant::now() < end, "the epoch was not raised");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Asked to stop, it sends its agents away instead of waiting for them.
    let request = NodeRequest {
        node_id: "h1".into(),
    };
    let stream = cluster.control(1).watch_config(request).await.unwrap();
    let mut stream = stream.into_inner();
    assert!(stream.message().await.unwrap().is_some());
    let mut member = cluster.members[1].take().unwrap();
    let asked = Instant::now();
    let kill = Command::new("kill").arg(member.id().to_string()).status();
    assert!(kill.unwrap().success());
    let end = loop {
        match stream.message().await {
            Ok(Some(_)) => {}
            other => break other,
        }
    };
    assert_eq!(end.unwrap_err().code(), Code::Unavailable);
    while member.try_wait().unwrap().is_none() {
        assert!(asked.elapsed() < Duration::from_secs(5), "still running");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
