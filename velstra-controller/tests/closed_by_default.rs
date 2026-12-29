//! A controller names what `default_action` closes to its guests, also when it
//! only reads what it already knew before the start.

mod support;

use std::{
    path::{Path, PathBuf},
    process::{Child, Command},
    time::{Duration, Instant},
};

use tonic::transport::Endpoint;
use velstra_proto::{Action, NetworkSpec, velstra_orchestrator_client::VelstraOrchestratorClient};

const NOTICE: &str = "also refuses unmatched traffic into its guests";

struct Controller(Child);
impl Drop for Controller {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(log: &Path, args: &[&str]) -> (Controller, u16) {
    let [agent, admin]: [u16; 2] = support::free_ports();
    let log = std::fs::File::create(log).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_velstra-controller"))
        .args(["serve", "--listen", &format!("127.0.0.1:{agent}")])
        .args(["--admin-listen", &format!("127.0.0.1:{admin}")])
        .args(args)
        .env("RUST_LOG", "info")
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .expect("spawn fabric controller");
    (Controller(child), admin)
}

/// An empty directory of this test's own.
fn fresh_dir(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The lines of `log` with the notice, once there are any; then a little longer
/// for one too many.
async fn notices(log: &Path) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let read = || -> Vec<String> {
        std::fs::read_to_string(log)
            .unwrap()
            .lines()
            .filter(|line| line.contains(NOTICE))
            .map(str::to_string)
            .collect()
    };
    while read().is_empty() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    read()
}

#[tokio::test]
async fn a_topology_file_is_announced_when_it_is_loaded() {
    let dir = fresh_dir("closed-by-default-file");
    let file = dir.join("topology.toml");
    std::fs::write(
        &file,
        r#"
[[network]]
vni = 100
name = "closed-net"
subnet = "10.0.0.0/24"
default_action = "drop"

[[security_group]]
name = "closed-group"
default_action = "drop"

[[security_group]]
name = "stated-group"
default_action = "drop"
inbound_default = "drop"
"#,
    )
    .unwrap();
    let log = dir.join("log");
    let _controller = start(&log, &["--topology", file.to_str().unwrap()]);
    let lines = notices(&log).await;
    assert_eq!(lines.len(), 2, "{lines:#?}");
    for name in ["closed-net", "closed-group"] {
        assert!(lines.iter().any(|line| line.contains(name)), "{lines:#?}");
    }
}

#[tokio::test]
async fn a_restarted_cluster_member_announces_what_it_had_stored() {
    let dir = fresh_dir("closed-by-default-raft");
    let store = dir.join("raft");
    let [raft]: [u16; 1] = support::free_ports();
    let (raft, store) = (format!("127.0.0.1:{raft}"), store.to_str().unwrap());
    let args = [
        "--node-id",
        "1",
        "--raft-listen",
        &raft,
        "--raft-dir",
        store,
        "--bootstrap",
    ];
    let log = dir.join("first");
    let (first, admin) = start(&log, &args);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let endpoint = Endpoint::from_shared(format!("http://127.0.0.1:{admin}")).unwrap();
        let added = match endpoint.connect().await {
            Ok(channel) => VelstraOrchestratorClient::new(channel)
                .add_network(NetworkSpec {
                    vni: 100,
                    name: "closed-net".into(),
                    subnet: "10.0.0.0/24".into(),
                    default_action: Action::Drop as i32,
                    ..Default::default()
                })
                .await
                .is_ok(),
            Err(_) => false,
        };
        if added {
            break;
        }
        assert!(Instant::now() < deadline, "no leader took the network");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(notices(&log).await.len(), 1);
    drop(first);

    let log = dir.join("second");
    let _second = start(&log, &args);
    let lines = notices(&log).await;
    assert_eq!(lines.len(), 1, "{lines:#?}");
}
