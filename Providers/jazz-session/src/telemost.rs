//! Telemost connection discovery and Goolom signalling adapted from olcRTC
//! (see NOTICE). Media uses ToTS datagrams inside VP8 RTP.
use crate::{
    rtc::{DataPlane, Media},
    MediaCarrier,
};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    time,
};
use tokio_tungstenite::tungstenite::{protocol::WebSocketConfig, Message};
use url::Url;
use uuid::Uuid;

const API_HOST: &str = "cloud-api.yandex.ru";
const ORIGIN: &str = "https://telemost.yandex.ru";
const CLIENT_VERSION: &str = "187.1.0";
const USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:149.0) Gecko/20100101 Firefox/149.0";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(25);
const KEEPALIVE: &[u8] = b"ToTS/Telemost media keepalive v1";
const TRACK_ID: &str = "tots-vp8";

#[derive(Debug, thiserror::Error)]
#[error("Telemost {0}")]
pub struct Error(&'static str);

type Result<T> = std::result::Result<T, Error>;

/// Accept Telemost meeting URLs and normalize international links for its guest API.
pub fn room_url(link: &str) -> Result<Url> {
    let url = Url::parse(link.trim()).map_err(|_| Error("requires a meeting URL"))?;
    if url.scheme() != "https"
        || !matches!(
            url.host_str(),
            Some("telemost.yandex.ru" | "telemost.yandex.com" | "telemost.360.yandex.ru")
        )
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(Error("requires an HTTPS Telemost meeting URL"));
    }
    let id = url.path().strip_prefix("/j/").unwrap_or_default();
    if id.is_empty() || id.len() > 32 || !id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error("meeting URL has an invalid room ID"));
    }
    Url::parse(&format!("{ORIGIN}/j/{id}")).map_err(|_| Error("invalid meeting URL"))
}

#[derive(Deserialize)]
struct ConnectionInfo {
    room_id: String,
    peer_id: String,
    credentials: String,
    client_configuration: ClientConfiguration,
}

#[derive(Deserialize)]
struct ClientConfiguration {
    media_server_url: String,
}

async fn connection_info(room: &Url, name: &str) -> Result<ConnectionInfo> {
    let escaped_room: String =
        url::form_urlencoded::byte_serialize(room.as_str().as_bytes()).collect();
    let endpoint = Url::parse(&format!(
        "https://{API_HOST}/telemost_front/v2/telemost/conferences/{escaped_room}/connection"
    ))
    .expect("fixed endpoint");
    let client = crate::egress::configure_http(reqwest::Client::builder())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(CONNECT_TIMEOUT)
        .build()
        .map_err(|_| Error("HTTP setup failed"))?;
    let response = client
        .get(endpoint)
        .query(&[
            ("next_gen_media_platform_allowed", "true"),
            ("display_name", name),
            ("waiting_room_supported", "true"),
        ])
        .header("User-Agent", USER_AGENT)
        .header("Accept", "*/*")
        .header("Content-Type", "application/json")
        .header("Client-Instance-Id", Uuid::new_v4().to_string())
        .header("X-Telemost-Client-Version", CLIENT_VERSION)
        .header("Idempotency-Key", Uuid::new_v4().to_string())
        .header("Origin", ORIGIN)
        .header("Referer", format!("{ORIGIN}/"))
        .send()
        .await
        .map_err(|_| Error("guest connection request failed"))?;
    let response = response.error_for_status().map_err(|error| {
        if let Some(status) = error.status() {
            tracing::warn!(%status, "Telemost guest connection request rejected");
        }
        Error("guest connection was rejected")
    })?;
    let info: ConnectionInfo = response
        .json()
        .await
        .map_err(|_| Error("invalid connection response"))?;
    if info.room_id.is_empty() || info.peer_id.is_empty() || info.credentials.is_empty() {
        return Err(Error("guest credentials are missing"));
    }
    Ok(info)
}

pub struct Session {
    plane: DataPlane,
    stop: watch::Sender<bool>,
    done: watch::Receiver<bool>,
    route_ips: Vec<Ipv4Addr>,
}

impl Session {
    pub async fn connect(room: &Url, name: &str) -> Result<Self> {
        let info = connection_info(room, name).await?;
        let url = Url::parse(&info.client_configuration.media_server_url)
            .map_err(|_| Error("invalid signalling endpoint"))?;
        if url.scheme() != "wss"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.host_str().is_none()
            || url.fragment().is_some()
        {
            return Err(Error("invalid signalling endpoint"));
        }
        let config = WebSocketConfig::default().max_message_size(Some(2 * 1024 * 1024));
        let (socket, _) = time::timeout(
            CONNECT_TIMEOUT,
            crate::ws::connect(url.as_str(), Some(config)),
        )
        .await
        .map_err(|_| Error("signalling handshake timed out"))?
        .map_err(|_| Error("signalling handshake failed"))?;

        let (stop, stop_rx) = watch::channel(false);
        let (done_tx, done) = watch::channel(false);
        let (setup_tx, setup_rx) = oneshot::channel();
        let hello = hello(info, name);
        tokio::spawn(async move {
            if let Err(error) = drive(socket, hello, stop_rx, setup_tx).await {
                tracing::warn!(%error, "Telemost session ended");
            }
            done_tx.send_replace(true);
        });
        // Dropping the last stop sender also stops signalling if the caller
        // cancels before readiness or the media handshake fails.
        let media = time::timeout(CONNECT_TIMEOUT, setup_rx)
            .await
            .map_err(|_| Error("server hello timed out"))?
            .map_err(|_| Error("signalling stopped before server hello"))?;
        let plane = media.data_plane();
        let mut ended = done.clone();
        tokio::select! {
            result = plane.wait_ready(CONNECT_TIMEOUT) => result.map_err(|_| Error("VP8 media connection timed out"))?,
            _ = ended.changed() => return Err(Error("signalling stopped during media setup")),
        }
        let mut route_ips = media.remote_ipv4s().await;
        for (host, port) in [
            (API_HOST, 443),
            (
                url.host_str().expect("validated host"),
                url.port().unwrap_or(443),
            ),
        ] {
            if let Ok(Ok(addresses)) = time::timeout(
                Duration::from_secs(2),
                tokio::net::lookup_host((host, port)),
            )
            .await
            {
                route_ips.extend(addresses.filter_map(|address| match address.ip() {
                    IpAddr::V4(ip) => Some(ip),
                    IpAddr::V6(_) => None,
                }));
            }
        }
        route_ips.sort_unstable();
        route_ips.dedup();
        Ok(Self {
            plane,
            stop,
            done,
            route_ips,
        })
    }

    pub fn route_ips(&self) -> &[Ipv4Addr] {
        &self.route_ips
    }

    pub fn is_closed(&self) -> bool {
        *self.done.borrow()
    }

    pub async fn send(&self, data: &[u8]) -> Result<()> {
        if self.is_closed() {
            return Err(Error("session is closed"));
        }
        self.plane
            .send(data)
            .await
            .map_err(|_| Error("VP8 send failed"))
    }

    pub async fn recv(&self) -> Result<Vec<u8>> {
        let mut done = self.done.clone();
        loop {
            let packet = tokio::select! {
                _ = done.wait_for(|done| *done) => return Err(Error("session is closed")),
                result = self.plane.recv() => result.map_err(|_| Error("VP8 receive failed"))?,
            };
            if packet != KEEPALIVE {
                return Ok(packet);
            }
        }
    }

    pub async fn close(&self) {
        self.stop.send_replace(true);
        let _ = time::timeout(
            Duration::from_secs(4),
            self.done.clone().wait_for(|done| *done),
        )
        .await;
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stop.send_replace(true);
    }
}

fn message(key: &str, value: Value) -> Value {
    json!({"uid": Uuid::new_v4().to_string(), (key): value})
}

fn capabilities() -> Value {
    json!({
        "offerAnswerMode": ["SEPARATE"],
        "initialSubscriberOffer": ["ON_HELLO"],
        "slotsMode": ["FROM_CONTROLLER"],
        "simulcastMode": ["DISABLED", "STATIC"],
        "selfVadStatus": ["FROM_SERVER", "FROM_CLIENT"],
        "dataChannelSharing": ["TO_RTP"],
        "videoEncoderConfig": ["NO_CONFIG", "ONLY_INIT_CONFIG", "RUNTIME_CONFIG"],
        "dataChannelVideoCodec": ["VP8", "UNIQUE_CODEC_FROM_TRACK_DESCRIPTION"],
        "bandwidthLimitationReason": ["BANDWIDTH_REASON_DISABLED", "BANDWIDTH_REASON_ENABLED"],
        "sdkDefaultDeviceManagement": ["SDK_DEFAULT_DEVICE_MANAGEMENT_DISABLED"],
        "joinOrderLayout": ["JOIN_ORDER_LAYOUT_DISABLED", "JOIN_ORDER_LAYOUT_ENABLED"],
        "pinLayout": ["PIN_LAYOUT_DISABLED"],
        "sendSelfViewVideoSlot": ["SEND_SELF_VIEW_VIDEO_SLOT_DISABLED"],
        "serverLayoutTransition": ["SERVER_LAYOUT_TRANSITION_DISABLED"],
        "sdkPublisherOptimizeBitrate": ["SDK_PUBLISHER_OPTIMIZE_BITRATE_DISABLED"],
        "sdkNetworkLostDetection": ["SDK_NETWORK_LOST_DETECTION_DISABLED"],
        "sdkNetworkPathMonitor": ["SDK_NETWORK_PATH_MONITOR_DISABLED"],
        "publisherVp9": ["PUBLISH_VP9_DISABLED"],
        "svcMode": ["SVC_MODE_DISABLED"],
        "subscriberOfferAsyncAck": ["SUBSCRIBER_OFFER_ASYNC_ACK_DISABLED"],
        "androidBluetoothRoutingFix": ["ANDROID_BLUETOOTH_ROUTING_FIX_DISABLED"],
        "fixedIceCandidatesPoolSize": ["FIXED_ICE_CANDIDATES_POOL_SIZE_DISABLED"],
        "sdkAndroidTelecomIntegration": ["SDK_ANDROID_TELECOM_INTEGRATION_DISABLED"],
        "setActiveCodecsMode": ["SET_ACTIVE_CODECS_MODE_DISABLED"],
        "subscriberDtlsPassiveMode": ["SUBSCRIBER_DTLS_PASSIVE_MODE_DISABLED"],
        "publisherOpusDred": ["PUBLISHER_OPUS_DRED_DISABLED"],
        "publisherOpusLowBitrate": ["PUBLISHER_OPUS_LOW_BITRATE_DISABLED"],
        "sdkAndroidDestroySessionOnTaskRemoved": ["SDK_ANDROID_DESTROY_SESSION_ON_TASK_REMOVED_DISABLED"],
        "svcModes": ["FALSE"], "reportTelemetryModes": ["TRUE"], "keepDefaultDevicesModes": ["FALSE"]
    })
}

fn hello(info: ConnectionInfo, name: &str) -> Value {
    message(
        "hello",
        json!({
            "participantMeta": {"name": name, "role": "SPEAKER", "description": "", "sendAudio": false, "sendVideo": true},
            "participantAttributes": {"name": name, "role": "SPEAKER", "description": ""},
            "sendAudio": false, "sendVideo": true, "sendSharing": false,
            "participantId": info.peer_id, "roomId": info.room_id,
            "serviceName": "telemost", "credentials": info.credentials,
            "capabilitiesOffer": capabilities(),
        "sdkInfo": {"implementation": "browser", "version": "5.27.0", "userAgent": USER_AGENT,
                "hwConcurrency": std::thread::available_parallelism().map_or(1, |n| n.get())},
            "sdkInitializationId": Uuid::new_v4().to_string(),
            "disablePublisher": false, "disableSubscriber": false, "disableSubscriberAudio": true
        }),
    )
}

async fn send(socket: &mut crate::ws::PinnedWebSocket, value: Value) -> Result<()> {
    send_ws(socket, Message::Text(value.to_string().into())).await
}

async fn send_ws(socket: &mut crate::ws::PinnedWebSocket, frame: Message) -> Result<()> {
    time::timeout(Duration::from_secs(5), socket.send(frame))
        .await
        .map_err(|_| Error("signalling write timed out"))?
        .map_err(|_| Error("signalling write failed"))
}

async fn drive(
    mut socket: crate::ws::PinnedWebSocket,
    hello: Value,
    mut stop: watch::Receiver<bool>,
    setup: oneshot::Sender<Arc<Media>>,
) -> Result<()> {
    send(&mut socket, hello).await?;
    let (ice_tx, mut ice_rx) = mpsc::unbounded_channel();
    let mut media = None;
    let result = signal(
        &mut socket,
        &mut stop,
        setup,
        &mut media,
        ice_tx,
        &mut ice_rx,
    )
    .await;
    if result.is_ok() {
        let _ = send(&mut socket, message("leave", json!({}))).await;
    }
    if let Some(media) = media {
        let _ = time::timeout(Duration::from_secs(3), media.close()).await;
    }
    result
}

async fn signal(
    socket: &mut crate::ws::PinnedWebSocket,
    stop: &mut watch::Receiver<bool>,
    setup: oneshot::Sender<Arc<Media>>,
    media: &mut Option<Arc<Media>>,
    ice_tx: mpsc::UnboundedSender<Value>,
    ice_rx: &mut mpsc::UnboundedReceiver<Value>,
) -> Result<()> {
    let mut setup = Some(setup);
    let mut published = false;
    let mut pub_offer_at = None;
    let mut sub_seq = json!(1);
    let ping_period = Duration::from_secs(5);
    let mut app_ping = time::interval_at(time::Instant::now() + ping_period, ping_period);
    let mut keepalive = time::interval(Duration::from_secs(1));
    let mut read_deadline = time::Instant::now() + Duration::from_secs(60);

    loop {
        tokio::select! {
            _ = stop.changed() => return Ok(()),
            _ = time::sleep_until(read_deadline) => return Err(Error("signalling read timed out")),
            _ = app_ping.tick() => send(socket, message("ping", json!({}))).await?,
            _ = keepalive.tick() => {
                if let Some(media) = media {
                    if media.connection_failed() {
                        return Err(Error("WebRTC connection failed"));
                    }
                    let plane = media.data_plane();
                    if plane.connected() {
                        time::timeout(Duration::from_secs(2), plane.send(KEEPALIVE)).await
                            .map_err(|_| Error("VP8 keepalive timed out"))?
                            .map_err(|_| Error("VP8 keepalive failed"))?;
                    }
                }
            }
            _ = async { time::sleep_until(pub_offer_at.expect("scheduled publisher offer")).await }, if pub_offer_at.is_some() => {
                pub_offer_at = None;
                let media = media.as_ref().expect("media initialized before offer");
                let offer = media.publish(TRACK_ID, "tots").await.map_err(|_| Error("publisher offer failed"))?;
                let sdp = offer["description"]["sdp"].as_str().ok_or(Error("missing publisher SDP"))?;
                let mid = sdp.lines().find_map(|line| line.strip_prefix("a=mid:")).ok_or(Error("missing publisher MID"))?;
                send(socket, message("publisherSdpOffer", json!({"pcSeq":1,"sdp":sdp,"tracks":[
                    {"mid":mid,"transceiverMid":mid,"kind":"VIDEO","priority":0,"label":TRACK_ID,
                     "codecs":{},"groupId":1,"description":""}
                ]}))).await?;
                published = true;
            }
            candidate = ice_rx.recv() => {
                let Some(event) = candidate else { return Err(Error("ICE callback closed")); };
                if let Some(items) = event["rtcIceCandidates"].as_array() {
                    for item in items {
                        let target = &item["target"];
                        let seq = if target == "SUBSCRIBER" { sub_seq.clone() } else { json!(1) };
                        send(socket, message("webrtcIceCandidate", json!({
                            "candidate":item["candidate"], "sdpMid":item["sdpMid"],
                            "sdpMlineIndex":item["sdpMLineIndex"], "target":target, "pcSeq":seq
                        }))).await?;
                    }
                }
            }
            frame = socket.next() => {
                let frame = frame.ok_or(Error("signalling socket closed"))?
                    .map_err(|_| Error("signalling read failed"))?;
                read_deadline = time::Instant::now() + Duration::from_secs(60);
                let text = match frame {
                    Message::Text(text) => text,
                    Message::Close(close) => {
                        tracing::warn!(code = close.map(|close| u16::from(close.code)), "Telemost signalling socket closed by SFU");
                        return Err(Error("signalling socket closed"));
                    }
                    Message::Ping(payload) => {
                        send_ws(socket, Message::Pong(payload)).await?;
                        continue;
                    }
                    _ => continue,
                };
                let event: Value = serde_json::from_str(&text).map_err(|_| Error("invalid signalling message"))?;
                let uid = event["uid"].as_str().unwrap_or_default();
                if event.pointer("/ack/status/code").and_then(Value::as_str).is_some_and(|code| code != "OK") {
                    if media.is_none() {
                        return Err(Error("conference rejected the join"));
                    }
                    tracing::debug!("Telemost signalling command was rejected");
                }
                if let Some(server) = event.get("serverHello") {
                    tracing::debug!("received Telemost server hello");
                    if media.is_none() {
                        let fallback = json!([{"urls":["stun:stun.rtc.yandex.net:3478"]}]);
                        let ice = server.pointer("/rtcConfiguration/iceServers").filter(|list| list.as_array().is_some_and(|list| !list.is_empty())).unwrap_or(&fallback);
                        let connection = Arc::new(Media::new(ice, ice_tx.clone(), MediaCarrier::Vp8Telemost)
                            .await.map_err(|_| Error("WebRTC initialization failed"))?);
                        *media = Some(connection.clone());
                        if let Some(setup) = setup.take() {
                            let _ = setup.send(connection);
                        }
                    }
                    ack(socket, uid).await?;
                }
                if let Some(offer) = event.get("subscriberSdpOffer") {
                    tracing::debug!("received Telemost subscriber offer");
                    let connection = media.as_ref().ok_or(Error("subscriber offer preceded server hello"))?;
                    sub_seq = offer.get("pcSeq").cloned().unwrap_or_else(|| json!(1));
                    let answer = connection.description(&json!({"method":"rtc:offer","description":{"type":"offer","sdp":offer["sdp"]}}))
                        .await.map_err(|_| Error("subscriber SDP negotiation failed"))?
                        .ok_or(Error("missing subscriber SDP answer"))?;
                    send(socket, message("subscriberSdpAnswer", json!({"pcSeq":sub_seq,"sdp":answer["description"]["sdp"]}))).await?;
                    ack(socket, uid).await?;
                    send(socket, message("setSlots", json!({
                        "slots": vec![json!({"width":1280,"height":720}); 8], "audioSlotsCount":0,
                        "key":1, "shutdownAllVideo":null, "withSelfView":false,
                        "selfViewVisibility":"ON_LOADING_THEN_SHOW", "gridConfig":{}
                    }))).await?;
                    if !published && pub_offer_at.is_none() {
                        pub_offer_at = Some(time::Instant::now() + Duration::from_millis(300));
                    }
                }
                if let Some(answer) = event.get("publisherSdpAnswer") {
                    tracing::debug!("received Telemost publisher answer");
                    let connection = media.as_ref().ok_or(Error("unexpected publisher answer"))?;
                    connection.description(&json!({"method":"rtc:answer","description":{"type":"answer","sdp":answer["sdp"]}}))
                        .await.map_err(|_| Error("publisher SDP negotiation failed"))?;
                    ack(socket, uid).await?;
                }
                if let (Some(connection), Some(candidate)) = (media.as_ref(), event.get("webrtcIceCandidate")) {
                    let candidate = json!({"candidate":candidate["candidate"],"sdpMid":candidate["sdpMid"],
                        "sdpMLineIndex":candidate["sdpMlineIndex"],"target":candidate["target"]});
                    let _ = connection.candidates(&[candidate]).await;
                }
                if event.get("ping").is_some() {
                    send(socket, json!({"uid":uid,"pong":{}})).await?;
                } else if ["updateDescription", "upsertDescription", "removeDescription", "slotsConfig", "slotsMeta", "vadActivity", "pong"].iter().any(|key| event.get(key).is_some()) {
                    ack(socket, uid).await?;
                }
                if ["conferenceClosed", "conferenceEnded", "roomClosed", "roomEnded", "callEnded"].iter().any(|key| event.get(key).is_some()) {
                    return Err(Error("conference ended"));
                }
            }
        }
    }
}

async fn ack(socket: &mut crate::ws::PinnedWebSocket, uid: &str) -> Result<()> {
    if !uid.is_empty() {
        send(socket, json!({"uid":uid,"ack":{"status":{"code":"OK"}}})).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_supported_meeting_domains_without_accepting_arbitrary_urls() {
        for host in [
            "telemost.yandex.com",
            "telemost.yandex.ru",
            "telemost.360.yandex.ru",
        ] {
            let input = format!("https://{host}/j/123456789");
            assert_eq!(
                room_url(&input).unwrap().as_str(),
                "https://telemost.yandex.ru/j/123456789"
            );
        }
        for input in [
            "http://telemost.yandex.ru/j/123",
            "https://telemost.yandex.ru.example.org/j/123",
            "https://telemost.yandex.ru/j/../123",
            "https://telemost.yandex.ru/j/123?extra=1",
        ] {
            assert!(room_url(input).is_err());
        }
    }
}
