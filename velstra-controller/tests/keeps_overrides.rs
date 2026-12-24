//! What an operator sets on a single controller outlives that controller.

use std::{
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus},
    sync::atomic::{AtomicU8, Ordering},
    time::{Duration, Instant},
};

use base64::{Engine, prelude::BASE64_STANDARD};
use prost::Message;
use tonic::{Code, transport::Channel};
use velstra_proto::{
    NodeConfig, NodeRequest, SetConfigRequest, velstra_admin_client::VelstraAdminClient,
    velstra_control_client::VelstraControlClient,
};

const AGENTS: u16 = 50051;
const ADMIN: u16 = 50052;
const RAFT: u16 = 50053;

struct Controller {
    dir: PathBuf,
    state: PathBuf,
    /// Its own, so that no other controller or connection has its ports.
    address: String,
    /// Whether it starts as the only member of a cluster.
    in_cluster: bool,
    process: Option<Child>,
}

/// A loopback address that no other test uses.
fn own_address() -> String {
    static NEXT: AtomicU8 = AtomicU8::new(1);
    let [.., high, low] = std::process::id().to_be_bytes();
    let next = NEXT.fetch_add(1, Ordering::Relaxed);
    format!("127.{high}.{low}.{next}")
}

impl Drop for Controller {
    fn drop(&mut self) {
        self.kill();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Controller {
    /// One that knows the node `a` from a file.
    fn new(test: &str) -> Self {
        let name = format!("velstra-overrides-{test}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("nodes")).unwrap();
        std::fs::write(dir.join("nodes/a.toml"), "default_action = \"pass\"").unwrap();
        Self {
            state: dir.join("state"),
            dir,
            address: own_address(),
            in_cluster: false,
            process: None,
        }
    }

    fn at(&self, port: u16) -> String {
        format!("{}:{port}", self.address)
    }

    fn start(&mut self) {
        let [agents, admin, raft] = [AGENTS, ADMIN, RAFT].map(|port| self.at(port));
        let mut command = Command::new(env!("CARGO_BIN_EXE_velstra-controller"));
        command
            .args(["serve", "--listen", &agents, "--admin-listen", &admin])
            .arg("--config-dir")
            .arg(self.dir.join("nodes"))
            .arg("--state-dir")
            .arg(&self.state);
        if self.in_cluster {
            command
                .args(["--node-id", "1", "--raft-listen", &raft])
                .args(["--bootstrap", "--peer", &format!("1={raft}"), "--raft-dir"])
                .arg(self.dir.join("raft"));
        }
        self.process = Some(command.spawn().expect("spawn controller"));
    }

    fn kill(&mut self) {
        if let Some(mut process) = self.process.take() {
            let _ = process.kill();
            let _ = process.wait();
        }
    }

    fn restart(&mut self) {
        self.kill();
        self.start();
    }

    /// How it ended by itself.
    async fn ended(&mut self) -> ExitStatus {
        let process = self.process.as_mut().unwrap();
        let limit = Instant::now() + Duration::from_secs(20);
        while Instant::now() < limit {
            if let Some(status) = process.try_wait().unwrap() {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the controller still runs");
    }

    async fn channel(&self, port: u16) -> Channel {
        let endpoint = Channel::from_shared(format!("http://{}", self.at(port))).unwrap();
        for _ in 0..200 {
            if let Ok(channel) = endpoint.connect().await {
                return channel;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the controller never came up");
    }

    /// Whether what it serves for `node` drops ICMP, as the override does.
    async fn quarantined(&self, node: &str) -> bool {
        let mut client = VelstraControlClient::new(self.channel(AGENTS).await);
        let node_id = node.to_string();
        let config = client
            .get_config(NodeRequest {
                node_id,
                ..Default::default()
            })
            .await;
        config.unwrap().into_inner().drop_icmp
    }

    async fn quarantine(&self, node: &str) -> Result<(), Code> {
        let request = SetConfigRequest {
            node_id: node.into(),
            config: Some(NodeConfig {
                drop_icmp: true,
                ..Default::default()
            }),
        };
        let mut client = VelstraAdminClient::new(self.channel(ADMIN).await);
        let answer = client.set_config(request).await;
        answer.map(drop).map_err(|refusal| refusal.code())
    }

    /// The same, once the cluster has a leader.
    async fn quarantine_in_cluster(&self, node: &str) {
        let limit = Instant::now() + Duration::from_secs(20);
        while let Err(code) = self.quarantine(node).await {
            assert!(Instant::now() < limit, "{code}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn release(&self, node: &str) {
        let mut client = VelstraAdminClient::new(self.channel(ADMIN).await);
        let node_id = node.to_string();
        client
            .delete_config(NodeRequest {
                node_id,
                ..Default::default()
            })
            .await
            .unwrap();
    }
}

fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_override_survives_a_restart_until_it_is_deleted() {
    let mut controller = Controller::new("restart");
    controller.start();
    assert!(!controller.quarantined("a").await);
    controller.quarantine("a").await.unwrap();
    controller.quarantine("b").await.unwrap();

    controller.restart();
    assert!(controller.quarantined("a").await);
    assert!(controller.quarantined("b").await);
    let files: Vec<_> = std::fs::read_dir(&controller.state).unwrap().collect();
    assert_eq!(files.len(), 1, "{files:?}");
    assert_eq!(mode(&files[0].as_ref().unwrap().path()), 0o600);
    assert_eq!(mode(&controller.state), 0o700);

    controller.release("a").await;
    controller.restart();
    assert!(!controller.quarantined("a").await);
    assert!(controller.quarantined("b").await);
}

/// It would be gone after the next restart, and nobody would know.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_override_that_cannot_be_kept_is_refused() {
    let mut controller = Controller::new("refused");
    // Not even root can create a directory there.
    controller.state = "/proc/velstra-state".into();
    controller.start();
    let refused = controller.quarantine("a").await;
    assert_eq!(refused, Err(Code::FailedPrecondition));
    assert!(!controller.quarantined("a").await);
}

/// Agents keep what they have while no controller answers. One that forgot an
/// override would give them a weaker configuration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_that_is_not_right_keeps_the_controller_from_starting() {
    let mut controller = Controller::new("damaged");
    controller.start();
    controller.quarantine("a").await.unwrap();
    controller.kill();
    let file = std::fs::read_dir(&controller.state).unwrap().next();
    let path = file.unwrap().unwrap().path();
    let text = std::fs::read_to_string(&path).unwrap();
    let set_mode = |mode| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    std::fs::write(&path, &text[..text.len() / 2]).unwrap();
    controller.start();
    assert!(!controller.ended().await.success());
    // Another setting, number 1000, as a later version would have it.
    let mut later = NodeConfig {
        drop_icmp: true,
        ..Default::default()
    }
    .encode_to_vec();
    later.extend([0xc0, 0x3e, 1]);
    let later = BASE64_STANDARD.encode(later);
    let entry = format!("format = 1\n[overrides]\na = \"{later}\"\n");
    std::fs::write(&path, entry).unwrap();
    controller.start();
    assert!(!controller.ended().await.success());

    std::fs::write(&path, &text).unwrap();
    set_mode(0o666);
    controller.start();
    assert!(!controller.ended().await.success());
    set_mode(0o600);
    controller.start();
    assert!(controller.quarantined("a").await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_controller_that_left_its_cluster_keeps_what_was_set_there() {
    let mut controller = Controller::new("left");
    controller.start();
    controller.quarantine("a").await.unwrap();
    controller.kill();

    controller.in_cluster = true;
    controller.start();
    controller.quarantine_in_cluster("b").await;
    controller.quarantine_in_cluster("c").await;
    controller.release("c").await;
    controller.kill();

    controller.in_cluster = false;
    for _ in 0..2 {
        controller.restart();
        assert!(controller.quarantined("b").await);
        // From before the cluster, which never had it.
        assert!(!controller.quarantined("a").await);
    }
    controller.release("b").await;
    controller.quarantine("a").await.unwrap();
    controller.restart();
    assert!(controller.quarantined("a").await);
}

/// A guest that was closed in the cluster would be open, and nobody would know.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_controller_that_cannot_read_its_clusters_state_asks_first() {
    let mut controller = Controller::new("lost");
    controller.start();
    controller.quarantine("a").await.unwrap();
    controller.kill();
    controller.in_cluster = true;
    controller.start();
    controller.quarantine_in_cluster("b").await;
    controller.kill();

    controller.in_cluster = false;
    std::fs::rename(
        controller.dir.join("raft"),
        controller.dir.join("elsewhere"),
    )
    .unwrap();
    controller.start();
    assert!(!controller.ended().await.success());
    std::fs::remove_file(controller.state.join("cluster.toml")).unwrap();
    controller.start();
    assert!(!controller.quarantined("a").await);
}
