//! WB Chat (chat.wb.ru) P2P call transport for ToTS.
//!
//! WB Chat allows exactly one call between a given pair of accounts, so a large
//! ToTS worker pool cannot open one call per worker. A single call therefore
//! carries several independent *lanes*: every lane negotiates its own
//! `RTCPeerConnection` over the call's signalling channel and therefore owns a
//! separate ICE/DTLS/SRTP flow. Each lane is an independent congestion domain,
//! which is what lets aggregate throughput grow with the worker count instead of
//! collapsing onto one shared media path.
//!
//! Lanes are tagged in the SDP publications (`totsLane`) because the signalling
//! channel is shared by all of them.

use crate::{
    protocol::peek_meta,
    providers::{native_channel, Provider, ProviderBootstrap},
    transport::DatagramPath,
    Error, Result,
};
use async_trait::async_trait;
use bytes::Bytes;
use parking_lot::RwLock;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeSet, HashMap},
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Weak,
    },
    time::Duration,
};
use tokio::{
    sync::{broadcast, mpsc, oneshot, watch, Mutex},
    task::{JoinHandle, JoinSet},
};
use tokio_tungstenite::{tungstenite::protocol::WebSocketConfig, MaybeTlsStream};
use uuid::Uuid;
use wb_chat::{
    realtime::{account_id, call_channel, websocket_request, Event, Realtime},
    CallState, CallType, Client,
};
use webrtc::{
    api::{
        media_engine::{MediaEngine, MIME_TYPE_OPUS},
        setting_engine::SettingEngine,
        APIBuilder,
    },
    data_channel::{
        data_channel_init::RTCDataChannelInit, data_channel_state::RTCDataChannelState,
        RTCDataChannel,
    },
    ice_transport::ice_server::RTCIceServer,
    peer_connection::{
        configuration::RTCConfiguration, peer_connection_state::RTCPeerConnectionState,
        sdp::session_description::RTCSessionDescription, RTCPeerConnection,
    },
    rtp::{header::Header, packet::Packet},
    rtp_transceiver::rtp_codec::RTCRtpCodecCapability,
    track::track_local::{track_local_static_rtp::TrackLocalStaticRTP, TrackLocalWriter},
};

#[path = "jazz-session/src/icemux.rs"]
mod icemux;

type Signal = Realtime<MaybeTlsStream<tokio::net::TcpStream>>;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
const RETRY_DELAY: Duration = Duration::from_secs(15);
const MAX_DATAGRAM: usize = 2048;
const RTP_CARRIER: &str = "tots-rtp-1";
/// Upper bound on independent media lanes inside one call.
const MAX_LANES: usize = 24;
/// Workers that share one lane before another lane is negotiated. A lane is its
/// own congestion domain, so this trades handshakes for aggregation.
const WORKERS_PER_LANE: usize = 4;
const EVENT_BUFFER: usize = 4096;
const INBOUND_QUEUE: usize = 8192;

#[derive(Clone, Deserialize)]
pub struct Accounts {
    client_user_id: String,
    server_user_id: String,
}

pub fn accounts(data: &Value) -> Result<Accounts> {
    let accounts: Accounts = serde_json::from_value(data.clone())
        .map_err(|_| Error::Config("wb-chat requires client_user_id and server_user_id".into()))?;
    if [&accounts.client_user_id, &accounts.server_user_id]
        .into_iter()
        .any(|id| {
            id.is_empty()
                || id.len() > 256
                || !id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte))
        })
        || accounts.client_user_id == accounts.server_user_id
    {
        return Err(Error::Config(
            "wb-chat requires two distinct user IDs".into(),
        ));
    }
    Ok(accounts)
}

/// Optional `lanes` / `lane_workers` tuning in `provider_data["wb-chat"]`.
fn lane_policy(data: &Value) -> (usize, usize) {
    let lanes = data
        .get("lanes")
        .and_then(Value::as_u64)
        .map(|value| value as usize)
        .unwrap_or(MAX_LANES)
        .clamp(1, MAX_LANES);
    let per_lane = data
        .get("lane_workers")
        .and_then(Value::as_u64)
        .map(|value| value as usize)
        .unwrap_or(WORKERS_PER_LANE)
        .clamp(1, 64);
    (lanes, per_lane)
}

pub struct WbChatProvider;

#[async_trait]
impl Provider for WbChatProvider {
    async fn bootstrap(&self, data: &Value) -> Result<ProviderBootstrap> {
        accounts(data)?;
        Ok(ProviderBootstrap::default())
    }

    async fn connect_native(&self, data: &Value) -> Result<Option<Arc<dyn DatagramPath>>> {
        let accounts = accounts(data)?;
        Ok(Some(connect_client(accounts).await?))
    }
}

async fn session_file(account: &str) -> Result<String> {
    let path = std::env::var_os("TOTS_WB_CHAT_SESSION_FILE").ok_or_else(|| {
        Error::Config("set TOTS_WB_CHAT_SESSION_FILE to the local WB Chat session file".into())
    })?;
    let file = tokio::fs::read(path)
        .await
        .map_err(|_| Error::Config("could not read local WB Chat session file".into()))?;
    let session = wb_chat::session_base64(&file).map_err(wb_error)?;
    validate_session_account(&session, account)?;
    Ok(session)
}

fn validate_session_account(session: &str, account: &str) -> Result<()> {
    if account_id(session).map_err(wb_error)? != account {
        return Err(Error::Config(
            "WB Chat session is for a different account".into(),
        ));
    }
    Ok(())
}

pub const SERVER_SESSION_KEY: &str = "server_session";

pub fn validate_server_session(data: &Value, session: &str) -> Result<()> {
    validate_session_account(session, &accounts(data)?.server_user_id)
}

fn wb_error(error: wb_chat::Error) -> Error {
    Error::Provider(error.to_string())
}

fn transport(detail: &'static str) -> Error {
    Error::Provider(detail.into())
}

async fn open_signal(session: &str, user_id: &str) -> Result<Signal> {
    let request = websocket_request(session).map_err(wb_error)?;
    let config = WebSocketConfig::default().max_message_size(Some(256 * 1024));
    let (socket, _) = tokio::time::timeout(
        Duration::from_secs(10),
        crate::ws::connect(request, Some(config)),
    )
    .await
    .map_err(|_| transport("WB Chat realtime connection timed out"))?
    .map_err(|error| match error {
        tokio_tungstenite::tungstenite::Error::Http(response) => {
            transport_http(response.status().as_u16())
        }
        _ => transport("WB Chat realtime connection failed"),
    })?;
    let mut signal = Signal::connect(socket, session).await.map_err(wb_error)?;
    signal
        .subscribe(&call_channel(user_id))
        .await
        .map_err(wb_error)?;
    Ok(signal)
}

fn transport_http(status: u16) -> Error {
    Error::Provider(format!("WB Chat realtime HTTP {status}"))
}

// ---------------------------------------------------------------------------
// Signalling
// ---------------------------------------------------------------------------

enum Command {
    Subscribe(String),
    Publish {
        channel: String,
        action: String,
        payload: Value,
    },
}

/// One owner task for the realtime socket.
///
/// Every lane publishes and listens on the same channel, so the socket is
/// serialised behind a command queue instead of being locked by one lane.
#[derive(Clone)]
struct Signaling {
    commands: mpsc::Sender<Command>,
    events: broadcast::Sender<Event>,
}

impl Signaling {
    fn start(mut signal: Signal) -> (Self, JoinHandle<()>) {
        let (commands, mut queue) = mpsc::channel::<Command>(256);
        let (events, _) = broadcast::channel(EVENT_BUFFER);
        let publisher = events.clone();
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    command = queue.recv() => {
                        let Some(command) = command else { return };
                        let result = match command {
                            Command::Subscribe(channel) => signal.subscribe(&channel).await,
                            Command::Publish { channel, action, payload } => {
                                signal.publish(&channel, &action, payload).await
                            }
                        };
                        if result.is_err() {
                            return;
                        }
                    }
                    event = signal.next_event() => {
                        match event {
                            Ok(event) => { let _ = publisher.send(event); }
                            Err(_) => return,
                        }
                    }
                }
            }
        });
        (Self { commands, events }, handle)
    }

    async fn subscribe(&self, channel: &str) -> Result<()> {
        self.commands
            .send(Command::Subscribe(channel.to_owned()))
            .await
            .map_err(|_| transport("WB Chat signalling closed"))
    }

    async fn publish(&self, channel: &str, action: &str, payload: Value) -> Result<()> {
        self.commands
            .send(Command::Publish {
                channel: channel.to_owned(),
                action: action.to_owned(),
                payload,
            })
            .await
            .map_err(|_| transport("WB Chat signalling closed"))
    }

    fn events(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }
}

fn lane_tag(event: &Event) -> Option<u8> {
    event.payload["totsLane"]
        .as_u64()
        .and_then(|value| u8::try_from(value).ok())
}

// ---------------------------------------------------------------------------
// Media lane
// ---------------------------------------------------------------------------

struct Lane {
    peer: Arc<RTCPeerConnection>,
    data: Arc<RTCDataChannel>,
    rtp: Option<RtpCarrier>,
    inbound: mpsc::Receiver<Bytes>,
    outbound: mpsc::Receiver<Vec<u8>>,
    /// Decrypted inbound datagrams are pushed here (the owning path's inbound).
    sink: mpsc::Sender<Vec<u8>>,
    closed: broadcast::Receiver<Event>,
    call_id: String,
}

impl Lane {
    /// Pump one lane until it dies, the call ends, or the peer closes it.
    async fn run(mut self) {
        let mut liveness = tokio::time::interval(Duration::from_secs(2));
        loop {
            tokio::select! {
                _ = liveness.tick() => {
                    if self.data.ready_state() != RTCDataChannelState::Open
                        || matches!(
                            self.peer.connection_state(),
                            RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed
                        )
                    {
                        break;
                    }
                }
                incoming = self.inbound.recv() => {
                    let Some(packet) = incoming else { break };
                    let _ = self.sink.try_send(packet.to_vec());
                }
                outgoing = self.outbound.recv() => {
                    let Some(packet) = outgoing else { break };
                    if packet.len() > MAX_DATAGRAM {
                        continue;
                    }
                    if let Some(rtp) = &mut self.rtp {
                        if rtp.send(packet).await.is_err() {
                            break;
                        }
                    } else if self.data.buffered_amount().await < 512 * 1024
                        && self.data.send(&Bytes::from(packet)).await.is_err()
                    {
                        break;
                    }
                }
                event = self.closed.recv() => {
                    match event {
                        Ok(event) => {
                            if matches!(event.call_action(), "ended" | "cancelled" | "timeout")
                                && event.payload["call_id"].as_str() == Some(self.call_id.as_str())
                            {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
        let _ = self.peer.close().await;
    }
}

struct RtpCarrier {
    track: Arc<TrackLocalStaticRTP>,
    sequence: u16,
    timestamp: u32,
}

impl RtpCarrier {
    async fn attach(peer: &RTCPeerConnection) -> Result<Self> {
        let track = Arc::new(TrackLocalStaticRTP::new(
            RTCRtpCodecCapability {
                mime_type: MIME_TYPE_OPUS.to_owned(),
                clock_rate: 48_000,
                channels: 2,
                ..Default::default()
            },
            RTP_CARRIER.to_owned(),
            "tots".to_owned(),
        ));
        let sender = peer
            .add_track(track.clone())
            .await
            .map_err(|_| transport("WB Chat RTP track setup failed"))?;
        tokio::spawn(async move { while sender.read_rtcp().await.is_ok() {} });
        Ok(Self {
            track,
            sequence: rand::random(),
            timestamp: rand::random(),
        })
    }

    async fn send(&mut self, payload: Vec<u8>) -> Result<()> {
        let packet = Packet {
            header: Header {
                version: 2,
                sequence_number: self.sequence,
                timestamp: self.timestamp,
                ..Default::default()
            },
            payload: Bytes::from(payload),
        };
        self.sequence = self.sequence.wrapping_add(1);
        // The payload is a datagram and has no media sampling interval.
        self.timestamp = self.timestamp.wrapping_add(24);
        self.track
            .write_rtp(&packet)
            .await
            .map_err(|_| transport("WB Chat RTP send failed"))?;
        Ok(())
    }
}

/// Everything a lane needs from the call to build its peer connection.
#[derive(Clone)]
struct CallContext {
    channel: String,
    call_id: String,
    local: String,
    remote: String,
    ice_servers: Vec<wb_chat::IceServer>,
    caller: bool,
}

async fn build_peer(ctx: &CallContext) -> Result<Arc<RTCPeerConnection>> {
    let mut settings = SettingEngine::default();
    settings.set_interface_filter(icemux::interface_filter());
    settings.set_ip_filter(Box::new(icemux::ip_filter));
    if let Some(mux) = icemux::pinned_udp_mux() {
        settings.set_udp_network(icemux::UDPNetwork::Muxed(mux));
    }
    let servers = ctx
        .ice_servers
        .iter()
        .map(|server| RTCIceServer {
            urls: server.urls.clone(),
            username: server.username.clone().unwrap_or_default(),
            credential: server.credential.clone().unwrap_or_default(),
        })
        .collect();
    let mut media = MediaEngine::default();
    media
        .register_default_codecs()
        .map_err(|_| transport("WB Chat codec setup failed"))?;
    let peer = APIBuilder::new()
        .with_media_engine(media)
        .with_setting_engine(settings)
        .build()
        .new_peer_connection(RTCConfiguration {
            ice_servers: servers,
            ..Default::default()
        })
        .await
        .map_err(|_| transport("WB Chat peer connection creation failed"))?;
    Ok(Arc::new(peer))
}

/// Negotiate one lane and return it together with its outbound sender.
async fn establish(
    signaling: &Signaling,
    ctx: &CallContext,
    lane: u8,
    sink: mpsc::Sender<Vec<u8>>,
    offer: Option<(RTCSessionDescription, bool)>,
) -> Result<(Lane, mpsc::Sender<Vec<u8>>)> {
    let peer = build_peer(ctx).await?;
    let (outbound_tx, outbound) = mpsc::channel::<Vec<u8>>(2048);
    let (data, rtp, inbound) = match negotiate(signaling, peer.clone(), ctx, lane, offer).await {
        Ok(value) => value,
        Err(error) => {
            let _ = peer.close().await;
            return Err(error);
        }
    };
    let closed = signaling.events();
    Ok((
        Lane {
            peer,
            data,
            rtp,
            inbound,
            outbound,
            sink,
            closed,
            call_id: ctx.call_id.clone(),
        },
        outbound_tx,
    ))
}

async fn negotiate(
    signaling: &Signaling,
    peer: Arc<RTCPeerConnection>,
    ctx: &CallContext,
    lane: u8,
    offer: Option<(RTCSessionDescription, bool)>,
) -> Result<(
    Arc<RTCDataChannel>,
    Option<RtpCarrier>,
    mpsc::Receiver<Bytes>,
)> {
    let data = peer
        .create_data_channel(
            "tots",
            Some(RTCDataChannelInit {
                ordered: Some(false),
                max_retransmits: Some(0),
                negotiated: Some(0),
                ..Default::default()
            }),
        )
        .await
        .map_err(|_| transport("WB Chat data channel creation failed"))?;
    let (opened_tx, opened_rx) = oneshot::channel();
    data.on_open(Box::new(move || {
        Box::pin(async move {
            let _ = opened_tx.send(());
        })
    }));
    let (sender, inbound) = mpsc::channel(1024);
    let data_inbound = sender.clone();
    data.on_message(Box::new(move |message| {
        if !message.is_string && message.data.len() <= MAX_DATAGRAM {
            let _ = data_inbound.try_send(message.data);
        }
        Box::pin(async {})
    }));
    peer.on_track(Box::new(move |track, receiver, _| {
        let sender = sender.clone();
        Box::pin(async move {
            if track.codec().capability.mime_type != MIME_TYPE_OPUS {
                return;
            }
            tokio::spawn(async move { while receiver.read_rtcp().await.is_ok() {} });
            tokio::spawn(async move {
                let mut buffer = vec![0; MAX_DATAGRAM + 64];
                while let Ok((packet, _)) = track.read(&mut buffer).await {
                    if packet.payload.len() <= MAX_DATAGRAM {
                        let _ = sender.try_send(packet.payload);
                    }
                }
            });
        })
    }));

    let mut events = signaling.events();
    let rtp = if ctx.caller {
        let rtp = RtpCarrier::attach(&peer).await?;
        let offer = peer
            .create_offer(None)
            .await
            .map_err(|_| transport("WB Chat offer creation failed"))?;
        let offer = gather(&peer, offer).await?;
        // The responder may still be subscribing when the first offer is
        // published, so the offer is repeated until an answer arrives.
        let (answer, use_rtp) = {
            let mut attempt = 0;
            loop {
                publish_sdp(signaling, ctx, lane, &offer, true).await?;
                match receive_sdp_once(&mut events, ctx, lane, "answer", Duration::from_secs(6))
                    .await?
                {
                    Some(value) => break value,
                    None => {
                        attempt += 1;
                        if attempt >= 5 {
                            return Err(transport("WB Chat answer was never published"));
                        }
                    }
                }
            }
        };
        peer.set_remote_description(answer)
            .await
            .map_err(|_| transport("WB Chat answer rejected"))?;
        use_rtp.then_some(rtp)
    } else {
        let (offer, use_rtp) = match offer {
            Some(value) => value,
            None => receive_sdp(&mut events, ctx, lane, "offer").await?,
        };
        let rtp = if use_rtp {
            Some(RtpCarrier::attach(&peer).await?)
        } else {
            None
        };
        peer.set_remote_description(offer)
            .await
            .map_err(|_| transport("WB Chat offer rejected"))?;
        let answer = peer
            .create_answer(None)
            .await
            .map_err(|_| transport("WB Chat answer creation failed"))?;
        let answer = gather(&peer, answer).await?;
        publish_sdp(signaling, ctx, lane, &answer, use_rtp).await?;
        rtp
    };
    tokio::select! {
        result = opened_rx => result.map_err(|_| transport("WB Chat data channel did not open"))?,
        _ = tokio::time::sleep(Duration::from_secs(20)) => {
            return Err(transport("WB Chat data channel did not open"));
        }
    }
    tracing::info!(
        lane,
        carrier = if rtp.is_some() { "rtp" } else { "sctp" },
        "WB Chat media lane connected"
    );
    Ok((data, rtp, inbound))
}

async fn gather(
    peer: &RTCPeerConnection,
    description: RTCSessionDescription,
) -> Result<RTCSessionDescription> {
    let mut ready = peer.gathering_complete_promise().await;
    peer.set_local_description(description)
        .await
        .map_err(|_| transport("WB Chat local SDP rejected"))?;
    let _ = tokio::time::timeout(Duration::from_secs(10), ready.recv()).await;
    peer.local_description()
        .await
        .ok_or_else(|| transport("WB Chat local SDP unavailable"))
}

async fn publish_sdp(
    signaling: &Signaling,
    ctx: &CallContext,
    lane: u8,
    sdp: &RTCSessionDescription,
    use_rtp: bool,
) -> Result<()> {
    signaling
        .publish(
            &ctx.channel,
            "call.sdp",
            json!({
                "type": "sdp",
                "from": ctx.local,
                "to": ctx.remote,
                "sdp": sdp,
                "totsMedia": use_rtp.then_some(RTP_CARRIER),
                "totsLane": lane,
            }),
        )
        .await
}

async fn receive_sdp(
    events: &mut broadcast::Receiver<Event>,
    ctx: &CallContext,
    lane: u8,
    expected_type: &str,
) -> Result<(RTCSessionDescription, bool)> {
    receive_sdp_once(events, ctx, lane, expected_type, Duration::from_secs(30))
        .await?
        .ok_or_else(|| transport("WB Chat SDP exchange timed out"))
}

async fn receive_sdp_once(
    events: &mut broadcast::Receiver<Event>,
    ctx: &CallContext,
    lane: u8,
    expected_type: &str,
    budget: Duration,
) -> Result<Option<(RTCSessionDescription, bool)>> {
    let wait = async {
        loop {
            let Ok(event) = events.recv().await else {
                return None;
            };
            if event.channel == ctx.channel
                && event.call_action() == "sdp"
                && event.payload["from"].as_str() == Some(ctx.remote.as_str())
                && event.payload["sdp"]["type"].as_str() == Some(expected_type)
                && lane_tag(&event) == Some(lane)
            {
                let Ok(sdp) =
                    serde_json::from_value::<RTCSessionDescription>(event.payload["sdp"].clone())
                else {
                    return None;
                };
                let use_rtp = event.payload["totsMedia"].as_str() == Some(RTP_CARRIER);
                return Some((sdp, use_rtp));
            }
        }
    };
    match tokio::time::timeout(budget, wait).await {
        Ok(value) => Ok(value),
        Err(_) => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// Client side: one call, several lanes
// ---------------------------------------------------------------------------

type Routes = parking_lot::Mutex<HashMap<(Uuid, u64), mpsc::Sender<Vec<u8>>>>;

struct ClientLane {
    outbound: mpsc::Sender<Vec<u8>>,
    alive: Arc<AtomicBool>,
    workers: Arc<AtomicUsize>,
}

struct LaneLease(Arc<AtomicUsize>);

impl Drop for LaneLease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct SharedCall {
    lanes: Mutex<Vec<ClientLane>>,
    routes: Arc<Routes>,
    demux: JoinHandle<()>,
    max_lanes: usize,
    workers_per_lane: usize,
    ctx: CallContext,
    signaling: Signaling,
    route_ips: Arc<RwLock<BTreeSet<Ipv4Addr>>>,
    /// Decrypted inbound datagrams from every lane land here.
    inbound: mpsc::Sender<Vec<u8>>,
}

impl SharedCall {
    fn inbound_sink(&self) -> mpsc::Sender<Vec<u8>> {
        self.inbound.clone()
    }
}

impl Drop for SharedCall {
    fn drop(&mut self) {
        self.demux.abort();
    }
}

#[derive(Default)]
pub struct WbChatPool {
    active: Mutex<PoolState>,
}

#[derive(Default)]
struct PoolState {
    call: Weak<SharedCall>,
    retry_after: Option<tokio::time::Instant>,
}

impl WbChatPool {
    pub async fn connect(
        &self,
        data: &Value,
        device_id: Uuid,
        session_id: u64,
    ) -> Result<Arc<dyn DatagramPath>> {
        let (max_lanes, workers_per_lane) = lane_policy(data);
        let mut active = self.active.lock().await;
        let shared = match active.call.upgrade() {
            Some(shared) if !shared.demux.is_finished() => shared,
            _ => {
                if active
                    .retry_after
                    .is_some_and(|deadline| tokio::time::Instant::now() < deadline)
                {
                    return Err(transport("WB Chat call retry is delayed"));
                }
                let shared = match start_call(accounts(data)?, max_lanes, workers_per_lane).await {
                    Ok(shared) => shared,
                    Err(error) => {
                        active.retry_after = Some(tokio::time::Instant::now() + RETRY_DELAY);
                        return Err(error);
                    }
                };
                active.call = Arc::downgrade(&shared);
                active.retry_after = None;
                shared
            }
        };
        let key = (device_id, session_id);
        let (lane, lease) = assign_lane(&shared).await?;
        let (sender, receiver) = mpsc::channel(256);
        {
            let mut routes = shared.routes.lock();
            if routes.contains_key(&key) || shared.demux.is_finished() {
                return Err(transport("WB Chat worker registration failed"));
            }
            routes.insert(key, sender);
        }
        Ok(Arc::new(WorkerPath {
            shared,
            key,
            lane,
            _lease: Some(lease),
            receiver: Mutex::new(receiver),
        }))
    }
}

/// Pick the lane with the fewest workers, negotiating a new one when every
/// existing lane is already at its worker budget.
async fn assign_lane(shared: &Arc<SharedCall>) -> Result<(mpsc::Sender<Vec<u8>>, LaneLease)> {
    let mut lanes = shared.lanes.lock().await;
    let live: Vec<usize> = lanes
        .iter()
        .enumerate()
        .filter(|(_, lane)| lane.alive.load(Ordering::Acquire))
        .map(|(index, _)| index)
        .collect();
    let least = live
        .iter()
        .copied()
        .min_by_key(|index| lanes[*index].workers.load(Ordering::Relaxed));

    let needs_lane = match least {
        Some(index) => lanes[index].workers.load(Ordering::Relaxed) >= shared.workers_per_lane,
        None => true,
    };
    if !needs_lane || lanes.len() >= shared.max_lanes {
        let index = least.ok_or_else(|| transport("WB Chat has no usable media lane"))?;
        let lane = &lanes[index];
        lane.workers.fetch_add(1, Ordering::Relaxed);
        return Ok((lane.outbound.clone(), LaneLease(lane.workers.clone())));
    }

    let id = u8::try_from(lanes.len()).map_err(|_| transport("WB Chat lane overflow"))?;
    let ctx = CallContext {
        caller: true,
        ..shared.ctx.clone()
    };
    // Negotiating while holding the lane lock serialises handshakes, which also
    // keeps lane ids stable and avoids duplicate offers for one id.
    let lane = tokio::time::timeout(
        CONNECT_TIMEOUT,
        establish(&shared.signaling, &ctx, id, shared.inbound_sink(), None),
    )
    .await
    .map_err(|_| transport("WB Chat lane negotiation timed out"))??;
    let (lane, outbound) = lane;
    let alive = Arc::new(AtomicBool::new(true));
    let guard = alive.clone();
    tokio::spawn(async move {
        lane.run().await;
        guard.store(false, Ordering::Release);
    });
    let workers = Arc::new(AtomicUsize::new(1));
    lanes.push(ClientLane {
        outbound: outbound.clone(),
        alive,
        workers: workers.clone(),
    });
    tracing::info!(lane = id, lanes = lanes.len(), "WB Chat media lane added");
    Ok((outbound, LaneLease(workers)))
}

async fn start_call(
    accounts: Accounts,
    max_lanes: usize,
    workers_per_lane: usize,
) -> Result<Arc<SharedCall>> {
    let session = session_file(&accounts.client_user_id).await?;
    let client = Client::with_http_settings(crate::egress::configure_http).map_err(wb_error)?;
    let signal = open_signal(&session, &accounts.client_user_id).await?;
    let (signaling, signal_task) = Signaling::start(signal);
    let mut events = signaling.events();
    let call = client
        .call(
            &session,
            &accounts.server_user_id,
            CallType::Audio,
            Uuid::new_v4(),
        )
        .await
        .map_err(wb_error)?;
    let channel = call_channel(&call.channel);
    signaling.subscribe(&channel).await?;
    let state = match wait_for_accept(&mut events, &call.call_id).await {
        Ok(state) => state,
        Err(error) => {
            let pending = CallState {
                call_id: call.call_id.clone(),
                version: call.version.clone().unwrap_or_else(|| "1".into()),
            };
            let _ = client.cancel_call(&session, &pending).await;
            return Err(error);
        }
    };

    let (path, endpoint) = native_channel::pair("wb-chat-p2p");
    native_channel::remember_url(&endpoint.route_ips, "https://chat.wb.ru").await;
    for url in call.rtc_config.ice_servers.iter().flat_map(|s| &s.urls) {
        if let Some((_, address)) = url.split_once(':') {
            let url = format!(
                "https://{}",
                address
                    .trim_start_matches("//")
                    .split('?')
                    .next()
                    .unwrap_or("")
            );
            native_channel::remember_url(&endpoint.route_ips, &url).await;
        }
    }

    let routes = Arc::new(Routes::default());
    let receiver = path.clone();
    let dispatch = routes.clone();
    let demux = tokio::spawn(async move {
        let mut buffer = vec![0; MAX_DATAGRAM];
        while let Ok(size) = receiver.recv(&mut buffer).await {
            let packet = &buffer[..size];
            if let Ok(meta) = peek_meta(packet) {
                if let Some(sender) = dispatch.lock().get(&(meta.device_id, meta.session_id)) {
                    let _ = sender.try_send(packet.to_vec());
                }
            }
        }
        dispatch.lock().clear();
    });

    let ctx = CallContext {
        channel,
        call_id: state.call_id.clone(),
        local: accounts.client_user_id.clone(),
        remote: accounts.server_user_id.clone(),
        ice_servers: call.rtc_config.ice_servers.clone(),
        caller: true,
    };
    let route_ips = endpoint.route_ips.clone();
    let inbound = endpoint.inbound.clone();
    let shared = Arc::new(SharedCall {
        lanes: Mutex::new(Vec::new()),
        routes,
        demux,
        max_lanes,
        workers_per_lane,
        ctx,
        signaling,
        route_ips,
        inbound: inbound.clone(),
    });
    let session_owned = session.clone();
    let state_owned = state.clone();
    let client_owned = client.clone();
    tokio::spawn(async move {
        let _ = signal_task.await;
        let _ = client_owned.end_call(&session_owned, &state_owned).await;
        path.stop();
    });
    // Prove the call before making it available to the worker pool.
    assign_lane(&shared).await?;
    Ok(shared)
}

async fn wait_for_accept(
    events: &mut broadcast::Receiver<Event>,
    call_id: &str,
) -> Result<CallState> {
    let wait = async {
        loop {
            let event = events
                .recv()
                .await
                .map_err(|_| transport("WB Chat signalling closed"))?;
            if event.payload["call_id"].as_str() != Some(call_id) {
                continue;
            }
            match event.call_action() {
                "accepted" => {
                    return event
                        .call_state()
                        .ok_or_else(|| transport("WB Chat acceptance has no call version"))
                }
                "declined" | "cancelled" | "ended" | "timeout" => {
                    return Err(transport("WB Chat call ended before acceptance"))
                }
                _ => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(30), wait)
        .await
        .map_err(|_| transport("WB Chat call acceptance timed out"))?
}

async fn connect_client(accounts: Accounts) -> Result<Arc<dyn DatagramPath>> {
    let (max_lanes, workers_per_lane) = (MAX_LANES, WORKERS_PER_LANE);
    let shared = start_call(accounts, max_lanes, workers_per_lane).await?;
    let lane = shared
        .lanes
        .lock()
        .await
        .first()
        .map(|lane| lane.outbound.clone())
        .ok_or_else(|| transport("WB Chat lane missing"))?;
    Ok(Arc::new(WorkerPath {
        shared,
        key: (Uuid::nil(), 0),
        lane,
        _lease: None,
        receiver: Mutex::new(mpsc::channel(1).1),
    }))
}

struct WorkerPath {
    shared: Arc<SharedCall>,
    key: (Uuid, u64),
    lane: mpsc::Sender<Vec<u8>>,
    _lease: Option<LaneLease>,
    receiver: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl Drop for WorkerPath {
    fn drop(&mut self) {
        self.shared.routes.lock().remove(&self.key);
    }
}

#[async_trait]
impl DatagramPath for WorkerPath {
    fn name(&self) -> &str {
        "wb-chat-p2p"
    }

    fn route_ips(&self) -> Vec<Ipv4Addr> {
        self.shared.route_ips.read().iter().copied().collect()
    }

    async fn send(&self, bytes: &[u8]) -> Result<()> {
        self.lane
            .send(bytes.to_vec())
            .await
            .map_err(|_| transport("WB Chat lane send queue closed"))
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let packet = self
            .receiver
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| transport("WB Chat worker receive queue closed"))?;
        let target = buf
            .get_mut(..packet.len())
            .ok_or_else(|| transport("WB Chat received oversized datagram"))?;
        target.copy_from_slice(&packet);
        Ok(packet.len())
    }
}

// ---------------------------------------------------------------------------
// Server side: accept one call and bridge every lane it opens
// ---------------------------------------------------------------------------

/// Server-side path: lanes are multiplexed by the ToTS session id in the
/// envelope, so one bridge carries every lane while each lane keeps its own
/// congestion domain on the wire.
pub struct LanePath {
    name: String,
    outbound: mpsc::Sender<Vec<u8>>,
    inbound: Mutex<mpsc::Receiver<Vec<u8>>>,
    shutdown: watch::Sender<bool>,
    route_ips: Arc<RwLock<BTreeSet<Ipv4Addr>>>,
}

impl LanePath {
    fn stop(&self) {
        let _ = self.shutdown.send(true);
    }
}

#[async_trait]
impl DatagramPath for LanePath {
    fn name(&self) -> &str {
        &self.name
    }

    fn route_ips(&self) -> Vec<Ipv4Addr> {
        self.route_ips.read().iter().copied().collect()
    }

    async fn send(&self, bytes: &[u8]) -> Result<()> {
        self.outbound
            .send(bytes.to_vec())
            .await
            .map_err(|_| transport("WB Chat lane router closed"))
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let mut inbound = self.inbound.lock().await;
        let packet = inbound
            .recv()
            .await
            .ok_or_else(|| transport("WB Chat lane receive queue closed"))?;
        let target = buf
            .get_mut(..packet.len())
            .ok_or_else(|| transport("WB Chat received oversized datagram"))?;
        target.copy_from_slice(&packet);
        Ok(packet.len())
    }

    async fn close(&self) -> Result<()> {
        self.stop();
        Ok(())
    }
}

pub async fn connect_server(data: &Value, device_id: Uuid) -> Result<Arc<dyn DatagramPath>> {
    let accounts = accounts(data)?;
    let (max_lanes, _) = lane_policy(data);
    // Fail fast only on a locally invalid session; the network side is retried
    // in the background so a provider hiccup at boot cannot leave the device
    // without a bridge forever.
    let server_session = data.get(SERVER_SESSION_KEY).and_then(Value::as_str);
    if let Some(session) = server_session {
        validate_session_account(session, &accounts.server_user_id)?;
    } else {
        session_file(&accounts.server_user_id).await?;
    }
    let server_session = server_session.map(str::to_owned);
    let (path, endpoint) = native_channel::pair("wb-chat-p2p");
    native_channel::remember_url(&endpoint.route_ips, "https://chat.wb.ru").await;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // One router queue: outbound datagrams are assigned to a lane by session id.
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(INBOUND_QUEUE);
    let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(INBOUND_QUEUE);
    let lane_path = Arc::new(LanePath {
        name: "wb-chat-p2p".into(),
        outbound: outbound_tx,
        inbound: Mutex::new(inbound_rx),
        shutdown: shutdown_tx,
        route_ips: endpoint.route_ips.clone(),
    });

    let lanes: Arc<parking_lot::Mutex<Vec<mpsc::Sender<Vec<u8>>>>> =
        Arc::new(parking_lot::Mutex::new(Vec::new()));
    let assigned: Arc<parking_lot::Mutex<HashMap<u64, usize>>> =
        Arc::new(parking_lot::Mutex::new(HashMap::new()));
    let cursor = Arc::new(AtomicUsize::new(0));
    let lanes_for_router = lanes.clone();
    let assigned_for_router = assigned.clone();
    let cursor_for_router = cursor.clone();
    tokio::spawn(async move {
        while let Some(packet) = outbound_rx.recv().await {
            let Some(index) = route_index(
                &packet,
                &lanes_for_router,
                &assigned_for_router,
                &cursor_for_router,
            ) else {
                continue;
            };
            let sender = {
                let lanes = lanes_for_router.lock();
                lanes.get(index).cloned()
            };
            if let Some(sender) = sender {
                // Await instead of dropping: a burst that overflows the lane queue
                // must back-pressure the ToTS send loop, not silently lose IP
                // packets that the inner TCP stack then has to recover.
                if sender.send(packet).await.is_err() {
                    // The lane is gone; the next datagram is re-routed.
                }
            }
        }
    });

    let path_owned = path.clone();
    let route_ips = endpoint.route_ips.clone();
    let mut shutdown = shutdown_rx.clone();
    let _ = device_id;
    tokio::spawn(async move {
        loop {
            if *shutdown.borrow() {
                break;
            }
            if let Err(error) = serve_calls(
                &accounts,
                server_session.as_deref(),
                max_lanes,
                &lanes,
                &inbound_tx,
                &route_ips,
                &mut shutdown,
            )
            .await
            {
                tracing::warn!(%error, "WB Chat bridge lost; reconnecting");
            }
            lanes.lock().clear();
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = tokio::time::sleep(RETRY_DELAY) => {}
            }
        }
        path_owned.stop();
    });
    Ok(lane_path)
}

/// One call lifetime: connect, accept exactly one incoming call, serve its lanes
/// until the call or the bridge ends.
async fn serve_calls(
    accounts: &Accounts,
    server_session: Option<&str>,
    max_lanes: usize,
    lanes: &Arc<parking_lot::Mutex<Vec<mpsc::Sender<Vec<u8>>>>>,
    inbound: &mpsc::Sender<Vec<u8>>,
    route_ips: &Arc<RwLock<BTreeSet<Ipv4Addr>>>,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<()> {
    let local_session;
    let session = if let Some(session) = server_session {
        session
    } else {
        local_session = session_file(&accounts.server_user_id).await?;
        &local_session
    };
    let client = Client::new().map_err(wb_error)?;
    let signal = open_signal(session, &accounts.server_user_id).await?;
    let (signaling, mut signal_task) = Signaling::start(signal);
    let mut events = signaling.events();
    let mut ctx: Option<CallContext> = None;
    let mut state: Option<CallState> = None;
    let mut next_lane = 0u8;
    let mut lane_tasks = JoinSet::new();

    let result = loop {
        let event = tokio::select! {
            _ = shutdown.changed() => break Ok(()),
            _ = &mut signal_task => break Err(transport("WB Chat signalling closed")),
            _ = lane_tasks.join_next(), if !lane_tasks.is_empty() => {
                if lane_tasks.is_empty() {
                    break Ok(());
                }
                continue;
            }
            event = events.recv() => event,
        };
        let event = match event {
            Ok(event) => event,
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => {
                break Err(transport("WB Chat signalling closed"))
            }
        };
        if ctx.is_none() {
            // Wait for the incoming call from the configured client account.
            if event.action_type != "call.incoming" && event.action_type != "vcs_p2p_call_incoming"
            {
                continue;
            }
            if event.channel != call_channel(&accounts.server_user_id)
                || event.payload["caller"]["user_id"].as_str()
                    != Some(accounts.client_user_id.as_str())
            {
                continue;
            }
            let Some(incoming) = event.call_state() else {
                continue;
            };
            let call = match client.accept_call(session, &incoming, None).await {
                Ok(call) => call,
                Err(error) => {
                    tracing::warn!(%error, "WB Chat call acceptance failed");
                    continue;
                }
            };
            let channel = call_channel(&call.channel);
            signaling.subscribe(&channel).await?;
            let accepted = CallState {
                call_id: call.call_id.clone(),
                version: call.version.clone().unwrap_or(incoming.version),
            };
            for url in call.rtc_config.ice_servers.iter().flat_map(|s| &s.urls) {
                if let Some((_, address)) = url.split_once(':') {
                    let url = format!(
                        "https://{}",
                        address
                            .trim_start_matches("//")
                            .split('?')
                            .next()
                            .unwrap_or("")
                    );
                    native_channel::remember_url(route_ips, &url).await;
                }
            }
            ctx = Some(CallContext {
                channel,
                call_id: accepted.call_id.clone(),
                local: accounts.server_user_id.clone(),
                remote: accounts.client_user_id.clone(),
                ice_servers: call.rtc_config.ice_servers.clone(),
                caller: false,
            });
            state = Some(accepted);
            next_lane = 0;
            lanes.lock().clear();
            tracing::info!("WB Chat call accepted; opening media lanes");
            continue;
        }

        let Some(call_ctx) = ctx.clone() else {
            continue;
        };
        let Some(call_state) = state.clone() else {
            continue;
        };
        if matches!(event.call_action(), "ended" | "cancelled" | "timeout")
            && event.payload["call_id"].as_str() == Some(call_state.call_id.as_str())
        {
            tracing::info!("WB Chat call ended");
            break Ok(());
        }
        if event.channel != call_ctx.channel
            || event.call_action() != "sdp"
            || event.payload["from"].as_str() != Some(call_ctx.remote.as_str())
            || event.payload["sdp"]["type"].as_str() != Some("offer")
        {
            continue;
        }
        let Some(lane) = lane_tag(&event) else {
            continue;
        };
        if lanes.lock().len() >= max_lanes || lane < next_lane {
            continue;
        }
        // The offer that woke this branch must be handed to the lane: the event
        // was already consumed from the shared queue.
        let offer =
            match serde_json::from_value::<RTCSessionDescription>(event.payload["sdp"].clone()) {
                Ok(sdp) => sdp,
                Err(_) => {
                    tracing::warn!(lane, "WB Chat published invalid SDP");
                    continue;
                }
            };
        let use_rtp = event.payload["totsMedia"].as_str() == Some(RTP_CARRIER);
        next_lane = lane.saturating_add(1);
        let signaling = signaling.clone();
        let sink = inbound.clone();
        let router = lanes.clone();
        lane_tasks.spawn(async move {
            match tokio::time::timeout(
                CONNECT_TIMEOUT,
                establish(&signaling, &call_ctx, lane, sink, Some((offer, use_rtp))),
            )
            .await
            {
                Ok(Ok((lane_media, outbound))) => {
                    {
                        let mut lanes = router.lock();
                        while lanes.len() <= usize::from(lane) {
                            // Keep lane ids aligned with the client's index.
                            lanes.push(mpsc::channel(1).0);
                        }
                        lanes[usize::from(lane)] = outbound;
                    }
                    tracing::info!(lane, "WB Chat media lane accepted");
                    lane_media.run().await;
                    tracing::warn!(lane, "WB Chat media lane closed");
                }
                Ok(Err(error)) => tracing::warn!(lane, %error, "WB Chat lane setup failed"),
                Err(_) => tracing::warn!(lane, "WB Chat lane setup timed out"),
            }
        });
    };

    lanes.lock().clear();
    lane_tasks.shutdown().await;
    signal_task.abort();
    if let Some(state) = state {
        let _ = client.end_call(session, &state).await;
    }
    result
}

/// Choose a lane for one outbound datagram: sticky per ToTS session, and a new
/// session goes to the least-loaded lane.
fn route_index(
    packet: &[u8],
    lanes: &Arc<parking_lot::Mutex<Vec<mpsc::Sender<Vec<u8>>>>>,
    assigned: &Arc<parking_lot::Mutex<HashMap<u64, usize>>>,
    cursor: &Arc<AtomicUsize>,
) -> Option<usize> {
    let session = peek_meta(packet).ok().map(|meta| meta.session_id);
    let count = lanes.lock().len();
    if count == 0 {
        return None;
    }
    if let Some(session) = session {
        if let Some(index) = assigned.lock().get(&session).copied() {
            if index < count {
                return Some(index);
            }
        }
    }
    let index = cursor.fetch_add(1, Ordering::Relaxed) % count;
    if let Some(session) = session {
        assigned.lock().insert(session, index);
    }
    Some(index)
}
