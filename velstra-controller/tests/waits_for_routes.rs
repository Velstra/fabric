//! A controller that takes routes from Wren answers agents once it has them all
//! (no root, no eBPF). Wren is a socket that says what the test wants.

mod support;

use std::{
    io::{BufRead, BufReader, Write},
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use velstra_proto::{NodeRequest, velstra_control_client::VelstraControlClient};

const FIRST: &str = "+ evpn vni 100 flood 10.0.0.2\n% end-of-dump\n";
const SECOND: &str = "+ evpn vni 100 flood 10.0.0.3\n";
/// When the second neighbour comes up and brings its route.
const CONVERGED: Duration = Duration::from_secs(4);

/// Answers one command, given the time since the start.
type Wren = fn(&str, Duration, &mut UnixStream) -> std::io::Result<()>;

fn without_bgp(command: &str, _: Duration, to: &mut UnixStream) -> std::io::Result<()> {
    let protocol = if command.contains("bgp") || command == "show evpn" {
        "bgp"
    } else {
        "evpn"
    };
    writeln!(to, "{protocol} is not enabled")
}

fn converging(command: &str, age: Duration, to: &mut UnixStream) -> std::io::Result<()> {
    match command {
        "show evpn" => writeln!(to, "EVI 1 vni 100 rd 10.0.0.1:1"),
        "show bgp neighbors" => {
            let second = if age < CONVERGED {
                "Idle"
            } else {
                "Established"
            };
            writeln!(to, "10.0.0.2 AS 1 Established\n10.0.0.3 AS 1 {second}")
        }
        "monitor evpn" => {
            to.write_all(FIRST.as_bytes())?;
            thread::sleep(CONVERGED.saturating_sub(age));
            to.write_all(SECOND.as_bytes())?;
            thread::sleep(Duration::from_secs(60));
            Ok(())
        }
        other => writeln!(to, "error: unknown command {other}"),
    }
}

struct Controller {
    child: Child,
    dir: PathBuf,
}

impl Drop for Controller {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn listen(socket: &Path, wren: Wren) {
    let listener = UnixListener::bind(socket).unwrap();
    let started = Instant::now();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut command = String::new();
                let mut lines = BufReader::new(stream.try_clone().unwrap());
                lines.read_line(&mut command).unwrap();
                let _ = wren(command.trim(), started.elapsed(), &mut { stream });
            });
        }
    });
}

/// How long the controller takes until it answers.
async fn time_to_answer(name: &str, wren: Wren) -> Duration {
    let dir = std::env::temp_dir().join(format!("velstra-routes-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let nodes = dir.join("nodes");
    std::fs::create_dir_all(&nodes).unwrap();
    std::fs::write(nodes.join("n1.toml"), "default_action = \"drop\"\n").unwrap();
    let socket = dir.join("wren.sock");
    listen(&socket, wren);
    let [port, admin] = support::free_ports();
    let started = Instant::now();
    let child = Command::new(env!("CARGO_BIN_EXE_velstra-controller"))
        .args(["serve", "--listen", &format!("127.0.0.1:{port}")])
        .args(["--admin-listen", &format!("127.0.0.1:{admin}")])
        .arg("--config-dir")
        .arg(&nodes)
        .arg("--state-dir")
        .arg(dir.join("state"))
        .arg("--wren-socket")
        .arg(&socket)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn controller");
    let _controller = Controller { child, dir };
    let endpoint = format!("http://127.0.0.1:{port}");
    while started.elapsed() < Duration::from_secs(40) {
        if let Ok(mut client) = VelstraControlClient::connect(endpoint.clone()).await {
            let request = NodeRequest {
                node_id: "n1".into(),
                has_config: true,
            };
            if client.get_config(request).await.is_ok() {
                return started.elapsed();
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{name}: no answer");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_controller_waits_until_the_routes_have_settled() {
    let (at_once, settled) = tokio::join!(
        time_to_answer("none", without_bgp),
        time_to_answer("converging", converging)
    );
    assert!(at_once < Duration::from_secs(10), "{at_once:?}");
    assert!(settled > CONVERGED, "{settled:?}: before the second route");
    assert!(settled < Duration::from_secs(20), "{settled:?}");
}
