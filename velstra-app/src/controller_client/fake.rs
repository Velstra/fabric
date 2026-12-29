//! A controller for tests, reached through a relay that can go silent.

// tonic's `Status` is large, and its traits return it by value.
#![allow(clippy::result_large_err)]

use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, tcp},
    sync::watch,
};
use tokio_stream::{Stream, wrappers::ReceiverStream};
use tonic::{Request, Response, Status, transport::Server};
use velstra_proto::{
    Ack, NodeConfig, NodeRequest, StatsReport,
    velstra_control_server::{VelstraControl, VelstraControlServer},
};

/// A config with some content.
pub fn config(version: u64) -> NodeConfig {
    NodeConfig {
        version,
        drop_icmp: true,
        ..Default::default()
    }
}

pub struct Controller {
    pub url: String,
    config: watch::Sender<NodeConfig>,
    refusing: watch::Sender<bool>,
    silent: watch::Sender<bool>,
    watches: Arc<AtomicUsize>,
    reports: Arc<AtomicUsize>,
}

impl Controller {
    /// Serve a config of `version`, reached through a relay.
    pub async fn start(version: u64) -> Self {
        let (config, configs) = watch::channel(config(version));
        let (refusing, refusal) = watch::channel(false);
        let (silent, silence) = watch::channel(false);
        let (watches, reports) = (Arc::default(), Arc::default());
        let service = Service {
            configs,
            refusal,
            watches: Arc::clone(&watches),
            reports: Arc::clone(&reports),
        };
        // Free the port for tonic, which binds by address.
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = probe.local_addr().unwrap();
        drop(probe);
        tokio::spawn(
            Server::builder()
                .add_service(VelstraControlServer::new(service))
                .serve(backend),
        );
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", relay.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((client, _)) = relay.accept().await {
                let server = loop {
                    if let Ok(server) = TcpStream::connect(backend).await {
                        break server;
                    }
                    tokio::task::yield_now().await;
                };
                let (client_read, client_write) = client.into_split();
                let (server_read, server_write) = server.into_split();
                tokio::spawn(pump(client_read, server_write, silence.clone()));
                tokio::spawn(pump(server_read, client_write, silence.clone()));
            }
        });
        Self {
            url,
            config,
            refusing,
            silent,
            watches,
            reports,
        }
    }

    pub fn publish(&self, version: u64) {
        self.publish_config(config(version));
    }

    pub fn publish_config(&self, config: NodeConfig) {
        self.config.send_replace(config);
    }

    /// Open streams, but end them without a config.
    pub fn refuse(&self, refuse: bool) {
        self.refusing.send_replace(refuse);
    }

    /// Pass nothing on any more, and close nothing.
    pub fn silence(&self) {
        self.silent.send_replace(true);
    }

    pub fn watches(&self) -> usize {
        self.watches.load(Ordering::SeqCst)
    }

    pub fn reports(&self) -> usize {
        self.reports.load(Ordering::SeqCst)
    }
}

async fn pump(
    mut from: tcp::OwnedReadHalf,
    mut to: tcp::OwnedWriteHalf,
    silence: watch::Receiver<bool>,
) {
    let mut buffer = [0; 4096];
    while let Ok(length @ 1..) = from.read(&mut buffer).await {
        if *silence.borrow() {
            // Hold both halves open, as a dead machine does.
            std::future::pending::<()>().await;
        }
        if to.write_all(&buffer[..length]).await.is_err() {
            return;
        }
    }
}

struct Service {
    configs: watch::Receiver<NodeConfig>,
    refusal: watch::Receiver<bool>,
    watches: Arc<AtomicUsize>,
    reports: Arc<AtomicUsize>,
}

#[tonic::async_trait]
impl VelstraControl for Service {
    type WatchConfigStream = Pin<Box<dyn Stream<Item = Result<NodeConfig, Status>> + Send>>;

    async fn get_config(&self, _: Request<NodeRequest>) -> Result<Response<NodeConfig>, Status> {
        Err(Status::unimplemented("not used by the agent"))
    }

    async fn watch_config(
        &self,
        _: Request<NodeRequest>,
    ) -> Result<Response<Self::WatchConfigStream>, Status> {
        self.watches.fetch_add(1, Ordering::SeqCst);
        let mut configs = self.configs.clone();
        configs.mark_changed();
        let refusing = *self.refusal.borrow();
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        tokio::spawn(async move {
            while !refusing && configs.changed().await.is_ok() {
                let config = configs.borrow_and_update().clone();
                if sender.send(Ok(config)).await.is_err() {
                    return;
                }
            }
        });
        let configs = ReceiverStream::new(receiver);
        Ok(Response::new(Box::pin(configs)))
    }

    async fn report_stats(&self, _: Request<StatsReport>) -> Result<Response<Ack>, Status> {
        self.reports.fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(Ack { ok: true }))
    }
}
