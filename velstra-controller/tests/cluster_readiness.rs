//! A member of a cluster answers agents only while it is known to be up to date.

// tonic's `Status` is large, and its clients return it by value.
#![allow(clippy::result_large_err)]

mod support;

use std::{
    collections::BTreeSet,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use tonic::{
    Code, Status,
    transport::{Certificate, Channel, ClientTlsConfig, Identity},
};
use velstra_proto::{
    AdoptRestoredStateRequest, FabricMark, HostSpec, NewClusterIdRequest, NodeConfig, NodeRequest,
    SetConfigRequest, velstra_admin_client::VelstraAdminClient,
    velstra_control_client::VelstraControlClient,
    velstra_orchestrator_client::VelstraOrchestratorClient,
};
use velstra_raft::network::pb::{RaftMsg, raft_service_client::RaftServiceClient};

/// Longer than an election or a confirmation takes, also on a busy machine.
const PATIENCE: Duration = Duration::from_secs(20);

struct Cluster {
    ports: [u16; 9],
    dir: PathBuf,
    members: [Option<Child>; 3],
    tls: bool,
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

impl Cluster {
    fn new(name: &str, tls: bool) -> Self {
        let name = format!("velstra-readiness-{name}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        Self {
            ports: support::free_ports(),
            dir,
            members: [None, None, None],
            tls,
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
            .arg(self.dir.join(member.to_string()))
            .arg("--state-dir")
            .arg(self.dir.join(format!("state-{member}")));
        if member == 0 {
            command.arg("--bootstrap");
            for (n, port) in self.ports[..3].iter().enumerate() {
                command.args(["--peer", &format!("{}=127.0.0.1:{port}", n + 1)]);
            }
        }
        if self.tls {
            for (option, file) in [
                ("--tls-cert", "server.pem"),
                ("--tls-key", "server.key"),
                ("--client-ca", "ca.pem"),
            ] {
                command.arg(option).arg(fixture(file));
            }
            // The name in the certificate that all members and this test use.
            command.args(["--admin-cn", "localhost", "--raft-peer-cn", "localhost"]);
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
        if !self.tls {
            let endpoint = Channel::from_shared(format!("http://127.0.0.1:{port}"));
            return endpoint.unwrap().connect_lazy();
        }
        let read = |name| std::fs::read(fixture(name)).unwrap();
        let tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(read("ca.pem")))
            .identity(Identity::from_pem(read("server.pem"), read("server.key")));
        let endpoint = Channel::from_shared(format!("https://127.0.0.1:{port}"));
        endpoint.unwrap().tls_config(tls).unwrap().connect_lazy()
    }

    fn control(&self, member: usize) -> VelstraControlClient<Channel> {
        VelstraControlClient::new(self.channel(3, member))
    }

    async fn config(&self, member: usize, node: &str) -> Result<NodeConfig, Status> {
        let request = NodeRequest {
            node_id: node.into(),
            ..Default::default()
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

    /// Wait until `members` have the same ID, and not `old`, and return it.
    async fn one_id(&self, members: &[usize], old: u64) -> u64 {
        let end = Instant::now() + PATIENCE;
        loop {
            let mut ids = BTreeSet::new();
            for member in members {
                ids.insert(self.served(*member).await.1.cluster);
            }
            if ids.len() == 1 && !ids.contains(&old) && !ids.contains(&0) {
                return ids.pop_first().unwrap();
            }
            assert!(Instant::now() < end, "{ids:?} after {old}");
            tokio::time::sleep(Duration::from_millis(100)).await;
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

async fn add_host(channel: Channel) -> Result<(), Status> {
    let host = HostSpec {
        id: "h1".into(),
        vtep: "10.0.0.1".into(),
        underlay_iface: "eth0".into(),
        underlay_mac: "02:00:00:00:00:01".into(),
        ..Default::default()
    };
    let mut client = VelstraOrchestratorClient::new(channel);
    client.add_host(host).await.map(drop)
}

/// Set an override on the node `h1`, or delete it.
async fn set_override(channel: Channel, config: Option<NodeConfig>) -> Result<(), Status> {
    let (node_id, mut client) = ("h1".to_string(), VelstraAdminClient::new(channel));
    match config {
        Some(_) => client
            .set_config(SetConfigRequest { node_id, config })
            .await
            .map(drop),
        None => client
            .delete_config(NodeRequest {
                node_id,
                ..Default::default()
            })
            .await
            .map(drop),
    }
}

fn an_override() -> Option<NodeConfig> {
    Some(NodeConfig {
        drop_icmp: true,
        ..Default::default()
    })
}

fn unavailable(answer: Result<NodeConfig, Status>) -> bool {
    answer.is_err_and(|status| status.code() == Code::Unavailable)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_answers_only_while_a_majority_confirms_its_state() {
    let mut cluster = Cluster::new("majority", false);
    // Alone and without a leader: it knows nothing, and says so.
    cluster.start(1);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(unavailable(cluster.config(1, "h1").await));

    cluster.start(2);
    cluster.start(0);
    cluster.write(add_host).await;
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
    cluster
        .write(|channel| set_override(channel, an_override()))
        .await;
    for member in 0..3 {
        cluster.serves(member, |config| config.drop_icmp).await;
    }
    cluster.kill(0);
    cluster.start(0);
    cluster.serves(0, |config| config.drop_icmp).await;
    cluster.write(|channel| set_override(channel, None)).await;
    for member in 0..3 {
        cluster
            .serves(member, |config| config.overlay.is_some())
            .await;
    }

    // The majority goes. The survivor ends its streams and stops answering.
    let request = NodeRequest {
        node_id: "h1".into(),
        ..Default::default()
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
        ..Default::default()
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

/// Tell the leader what a third member would that has seen a later change of the
/// settings. The others refuse it.
async fn report_a_later_change(cluster: &Cluster) {
    for member in 0..2 {
        let report = r#"{"member":3,"applied":0,"cluster":0,"changed":1000000}"#;
        let message = RaftMsg {
            data: report.into(),
        };
        let mut client = RaftServiceClient::new(cluster.channel(0, member));
        let _ = client.confirm(message).await;
    }
}

/// The leader ran an earlier version when an override was set, so its state is
/// complete and still lacks it. It waits for the member that knows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leader_that_lacks_settings_does_not_answer() {
    let mut cluster = Cluster::new("lacks", false);
    cluster.start(0);
    cluster.start(1);
    cluster.write(add_host).await;
    for member in 0..2 {
        cluster.served(member).await;
    }
    let end = Instant::now() + PATIENCE;
    let is_silent = async |member| unavailable(cluster.config(member, "h1").await);
    while !is_silent(0).await && !is_silent(1).await {
        assert!(Instant::now() < end, "the leader still answers");
        report_a_later_change(&cluster).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    // That member is gone, and nobody else has more.
    for member in 0..2 {
        cluster.served(member).await;
    }
}

async fn new_id(channel: Channel, without: Vec<u64>) -> Result<(), Status> {
    let mut client = VelstraOrchestratorClient::new(channel);
    let request = NewClusterIdRequest { without };
    client.new_cluster_id(request).await.map(drop)
}

/// One controller never comes. The others go on without it once an operator
/// says so, and a restored cluster gets another ID than the one it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_can_give_the_cluster_an_id() {
    let mut cluster = Cluster::new("id", false);
    cluster.start(0);
    cluster.start(1);
    cluster.write(add_host).await;
    // They answer without an ID after a while, and have reported by then.
    for member in 0..2 {
        assert_eq!(cluster.served(member).await.1.cluster, 0);
    }
    for without in [vec![], vec![2], vec![2, 3]] {
        for member in 0..2 {
            let answer = new_id(cluster.channel(6, member), without.clone()).await;
            assert!(answer.is_err(), "without {without:?}");
        }
    }
    cluster.write(|channel| new_id(channel, vec![3])).await;
    let first = cluster.one_id(&[0, 1], 0).await;
    for member in 0..2 {
        let answer = new_id(cluster.channel(6, member), vec![3]).await;
        assert!(answer.is_err(), "it has an ID");
    }

    cluster.start(2);
    assert_eq!(cluster.one_id(&[0, 1, 2], 0).await, first);
    cluster.write(|channel| new_id(channel, vec![])).await;
    cluster.one_id(&[0, 1, 2], first).await;
}

/// The members ask each other over the same authenticated channel as Raft.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cluster_with_mutual_tls_confirms_its_state_too() {
    let mut cluster = Cluster::new("tls", true);
    (0..3).for_each(|member| cluster.start(member));
    cluster.write(add_host).await;
    cluster
        .write(|channel| set_override(channel, an_override()))
        .await;
    let mut ids = BTreeSet::new();
    for member in 0..3 {
        cluster.serves(member, |config| config.drop_icmp).await;
        ids.insert(cluster.served(member).await.1.cluster);
    }
    assert!(ids.len() == 1 && !ids.contains(&0), "{ids:?}");
}
