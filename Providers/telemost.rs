use crate::{
    protocol::peek_meta,
    providers::{native_channel, Provider, ProviderBootstrap},
    transport::DatagramPath,
    Error, Result,
};
use async_trait::async_trait;
use jazz_session::telemost::{room_url, Session};
use serde_json::Value;
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Weak,
    },
    time::Duration,
};
use tokio::{
    sync::{mpsc, Mutex},
    task::JoinHandle,
};
use url::Url;
use uuid::Uuid;

const WORKER_QUEUE: usize = 256;

#[derive(Default)]
pub struct TelemostProvider;

pub fn configured_room(data: &Value) -> Result<Url> {
    let link = data
        .get("join_link")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Config("provider_data.telemost requires join_link".into()))?;
    room_url(link).map_err(provider_error)
}

fn provider_error(error: jazz_session::telemost::Error) -> Error {
    Error::Provider(error.to_string())
}

#[async_trait]
impl Provider for TelemostProvider {
    async fn bootstrap(&self, data: &Value) -> Result<ProviderBootstrap> {
        configured_room(data)?;
        Ok(ProviderBootstrap::default())
    }

    async fn connect_native(&self, data: &Value) -> Result<Option<Arc<dyn DatagramPath>>> {
        let session = Session::connect(&configured_room(data)?, "ToTS client")
            .await
            .map_err(provider_error)?;
        Ok(Some(Arc::new(RoomPath(session))))
    }
}

pub async fn connect_server(data: &Value, device_id: Uuid) -> Result<Arc<dyn DatagramPath>> {
    let room = configured_room(data)?;
    let session = Session::connect(&room, "ToTS server")
        .await
        .map_err(provider_error)?;
    let (path, endpoint) = native_channel::pair("telemost-vp8");
    tokio::spawn(run_server_room(room, device_id, session, endpoint));
    Ok(path)
}

async fn run_server_room(
    room: Url,
    device_id: Uuid,
    mut session: Session,
    mut endpoint: native_channel::ChannelEndpoint,
) {
    loop {
        loop {
            tokio::select! {
                _ = endpoint.shutdown.changed() => {
                    session.close().await;
                    return;
                }
                packet = endpoint.outbound.recv() => {
                    let Some(packet) = packet else {
                        session.close().await;
                        return;
                    };
                    if !tokio::time::timeout(Duration::from_secs(2), session.send(&packet))
                        .await.is_ok_and(|result| result.is_ok())
                    {
                        break;
                    }
                }
                packet = session.recv() => match packet {
                    Ok(packet) => {
                        if peek_meta(&packet).is_ok_and(|meta| meta.device_id == device_id) {
                            let _ = endpoint.inbound.try_send(packet);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        session.close().await;
        tracing::warn!(%device_id, "Telemost server media disconnected; rejoining");
        loop {
            // Dropping the setup future also tears down a partially started room.
            let joined = tokio::select! {
                _ = endpoint.shutdown.changed() => return,
                joined = async {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    Session::connect(&room, "ToTS server").await
                } => joined,
            };
            match joined {
                Ok(connected) => {
                    session = connected;
                    tracing::info!(%device_id, "Telemost server media recovered");
                    break;
                }
                Err(error) => tracing::warn!(%device_id, %error, "Telemost server rejoin failed"),
            }
        }
    }
}

struct RoomPath(Session);

#[async_trait]
impl DatagramPath for RoomPath {
    fn name(&self) -> &str {
        "telemost-vp8"
    }

    fn route_ips(&self) -> Vec<Ipv4Addr> {
        self.0.route_ips().to_vec()
    }

    async fn send(&self, data: &[u8]) -> Result<()> {
        self.0.send(data).await.map_err(provider_error)
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        loop {
            let packet = self.0.recv().await.map_err(provider_error)?;
            if peek_meta(&packet).is_ok() {
                return copy_packet(&packet, buf);
            }
        }
    }

    async fn close(&self) -> Result<()> {
        self.0.close().await;
        Ok(())
    }
}

type WorkerRoutes = parking_lot::Mutex<HashMap<(Uuid, u64), mpsc::Sender<Vec<u8>>>>;

/// One conference participant per client configuration. Each worker retains
/// its own encryption, liveness probes, queues and authenticated session ID.
#[derive(Default)]
pub struct TelemostPool {
    room: Mutex<Weak<SharedRoom>>,
}

impl TelemostPool {
    pub async fn connect(
        &self,
        data: &Value,
        device_id: Uuid,
        session_id: u64,
    ) -> Result<Arc<dyn DatagramPath>> {
        let room_url = configured_room(data)?;
        let mut current = self.room.lock().await;
        let shared = match current.upgrade() {
            Some(shared) if !shared.session.is_closed() && shared.room_url == room_url => shared,
            _ => {
                let session = Session::connect(&room_url, "ToTS client")
                    .await
                    .map_err(provider_error)?;
                let shared = SharedRoom::new(room_url, Arc::new(session));
                *current = Arc::downgrade(&shared);
                shared
            }
        };
        let key = (device_id, session_id);
        let (sender, receiver) = mpsc::channel(WORKER_QUEUE);
        {
            let mut workers = shared.workers.lock();
            if workers.contains_key(&key) {
                return Err(Error::Transport(
                    "Telemost worker is already registered".into(),
                ));
            }
            if shared.receive_task.is_finished() {
                return Err(Error::Transport("Telemost receive task is closed".into()));
            }
            workers.insert(key, sender);
        }
        Ok(Arc::new(WorkerPath {
            shared,
            key,
            registered: AtomicBool::new(true),
            receiver: Mutex::new(receiver),
        }))
    }
}

struct SharedRoom {
    room_url: Url,
    session: Arc<Session>,
    workers: Arc<WorkerRoutes>,
    receive_task: JoinHandle<()>,
}

impl SharedRoom {
    fn new(room_url: Url, session: Arc<Session>) -> Arc<Self> {
        let workers = Arc::new(WorkerRoutes::default());
        let demux = workers.clone();
        let receiver = session.clone();
        let receive_task = tokio::spawn(async move {
            while let Ok(packet) = receiver.recv().await {
                dispatch(&demux, packet);
            }
            demux.lock().clear();
        });
        Arc::new(Self {
            room_url,
            session,
            workers,
            receive_task,
        })
    }
}

impl Drop for SharedRoom {
    fn drop(&mut self) {
        self.receive_task.abort();
    }
}

fn dispatch(workers: &WorkerRoutes, packet: Vec<u8>) {
    if let Ok(meta) = peek_meta(&packet) {
        if let Some(worker) = workers.lock().get(&(meta.device_id, meta.session_id)) {
            // Keep the media receiver moving if an individual worker is busy.
            let _ = worker.try_send(packet);
        }
    }
}

struct WorkerPath {
    shared: Arc<SharedRoom>,
    key: (Uuid, u64),
    registered: AtomicBool,
    receiver: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl WorkerPath {
    fn unregister(&self) {
        if self.registered.swap(false, Ordering::AcqRel) {
            self.shared.workers.lock().remove(&self.key);
        }
    }
}

impl Drop for WorkerPath {
    fn drop(&mut self) {
        self.unregister();
    }
}

#[async_trait]
impl DatagramPath for WorkerPath {
    fn name(&self) -> &str {
        "telemost-vp8"
    }

    fn route_ips(&self) -> Vec<Ipv4Addr> {
        self.shared.session.route_ips().to_vec()
    }

    async fn send(&self, data: &[u8]) -> Result<()> {
        self.shared.session.send(data).await.map_err(provider_error)
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let packet = self
            .receiver
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| Error::Transport("Telemost worker queue is closed".into()))?;
        copy_packet(&packet, buf)
    }

    async fn close(&self) -> Result<()> {
        self.unregister();
        Ok(())
    }
}

fn copy_packet(packet: &[u8], buf: &mut [u8]) -> Result<usize> {
    let output = buf
        .get_mut(..packet.len())
        .ok_or_else(|| Error::Transport("Telemost datagram exceeds receive buffer".into()))?;
    output.copy_from_slice(packet);
    Ok(packet.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto::PacketCrypto,
        protocol::{seal_datagram, EnvelopeMeta, Frame},
    };

    #[test]
    fn demultiplexes_only_matching_device_and_session() {
        let routes = WorkerRoutes::default();
        let device = Uuid::new_v4();
        let crypto = PacketCrypto::derive("test-password", device).unwrap();
        let packet = |device_id, session_id| {
            seal_datagram(
                &crypto,
                EnvelopeMeta {
                    device_id,
                    session_id,
                    sequence: 1,
                },
                &Frame::Probe {
                    token: 1,
                    sent_micros: 2,
                },
            )
            .unwrap()
        };
        let (first_tx, mut first_rx) = mpsc::channel(1);
        let (second_tx, mut second_rx) = mpsc::channel(1);
        routes.lock().insert((device, 1), first_tx);
        routes.lock().insert((device, 2), second_tx);
        let first = packet(device, 1);
        let second = packet(device, 2);
        dispatch(&routes, packet(Uuid::new_v4(), 1));
        dispatch(&routes, packet(device, 3));
        dispatch(&routes, first.clone());
        dispatch(&routes, first.clone()); // Full worker queue must never stall another worker.
        dispatch(&routes, second.clone());
        assert_eq!(first_rx.try_recv().unwrap(), first);
        assert_eq!(second_rx.try_recv().unwrap(), second);
        assert!(first_rx.try_recv().is_err());
        assert!(second_rx.try_recv().is_err());
    }
}
