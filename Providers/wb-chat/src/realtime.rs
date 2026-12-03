use std::{collections::VecDeque, time::Duration};

use futures_util::{SinkExt, StreamExt};
use prost::Message as _;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::{
    tungstenite::{client::IntoClientRequest, http::Request, Message},
    WebSocketStream,
};

use crate::{CallState, Error, Session};

const URL: &str = "wss://chat.wb.ru/realtime-svc/connection/websocket";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PENDING: usize = 128;

#[derive(Clone, PartialEq, prost::Message)]
struct Command {
    #[prost(uint32, tag = "1")]
    id: u32,
    #[prost(message, optional, tag = "4")]
    connect: Option<Connect>,
    #[prost(message, optional, tag = "5")]
    subscribe: Option<Subscribe>,
    #[prost(message, optional, tag = "6")]
    unsubscribe: Option<Subscribe>,
    #[prost(message, optional, tag = "7")]
    publish: Option<Publish>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Connect {
    #[prost(string, tag = "1")]
    token: String,
    #[prost(string, tag = "4")]
    name: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Subscribe {
    #[prost(string, tag = "1")]
    channel: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Publish {
    #[prost(string, tag = "1")]
    channel: String,
    #[prost(bytes, tag = "2")]
    data: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Reply {
    #[prost(uint32, tag = "1")]
    id: u32,
    #[prost(message, optional, tag = "2")]
    error: Option<RemoteError>,
    #[prost(message, optional, tag = "4")]
    push: Option<Push>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct RemoteError {
    #[prost(uint32, tag = "1")]
    code: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Push {
    #[prost(string, tag = "2")]
    channel: String,
    #[prost(message, optional, tag = "4")]
    publication: Option<Publication>,
    #[prost(message, optional, tag = "11")]
    disconnect: Option<RemoteError>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Publication {
    #[prost(bytes, tag = "4")]
    data: Vec<u8>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    #[serde(skip)]
    pub channel: String,
    pub action_type: String,
    pub payload: Value,
}

impl Event {
    pub fn call_action(&self) -> &str {
        self.action_type
            .strip_prefix("call.")
            .or_else(|| self.action_type.strip_prefix("vcs_p2p_call_"))
            .unwrap_or(&self.action_type)
    }

    pub fn call_state(&self) -> Option<CallState> {
        let version = &self.payload["version"];
        Some(CallState {
            call_id: self.payload["call_id"].as_str()?.to_owned(),
            version: version
                .as_str()
                .map(str::to_owned)
                .or_else(|| version.as_u64().map(|value| value.to_string()))?,
        })
    }
}

/// Upgrade only to WB Chat's realtime origin. Use a fresh socket per account.
pub fn websocket_request(session: &str) -> Result<Request<()>, Error> {
    let session = Session::decode(session)?;
    let mut request = URL.into_client_request().map_err(|_| Error::Transport)?;
    let headers = request.headers_mut();
    headers.insert(
        "origin",
        crate::ORIGIN.parse().map_err(|_| Error::Transport)?,
    );
    headers.insert(
        "sec-websocket-protocol",
        "centrifuge-protobuf"
            .parse()
            .map_err(|_| Error::Transport)?,
    );
    headers.insert(
        "token",
        session
            .access_token
            .parse()
            .map_err(|_| Error::InvalidSession)?,
    );
    if let Some(key) = &session.validation_key {
        headers.insert(
            "x-wbid-sdk-validation-key",
            key.parse().map_err(|_| Error::InvalidSession)?,
        );
    }
    Ok(request)
}

pub fn account_id(session: &str) -> Result<String, Error> {
    Ok(Session::decode(session)?.user_id)
}

pub fn call_channel(channel: &str) -> String {
    format!(
        "#wbp2pcall:{}",
        channel.strip_prefix("#wbp2pcall:").unwrap_or(channel)
    )
}

pub struct Realtime<S> {
    socket: WebSocketStream<S>,
    next_id: u32,
    replies: VecDeque<Reply>,
    events: VecDeque<Event>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Realtime<S> {
    pub async fn connect(socket: WebSocketStream<S>, encoded: &str) -> Result<Self, Error> {
        let session = Session::decode(encoded)?;
        let token = match session.validation_key {
            Some(key) => format!("{key}:{}", session.access_token),
            None => session.access_token,
        };
        let mut client = Self {
            socket,
            next_id: 0,
            replies: VecDeque::new(),
            events: VecDeque::new(),
        };
        client
            .send_command(Command {
                connect: Some(Connect {
                    token,
                    name: "ru.wb.workspace".into(),
                }),
                ..Default::default()
            })
            .await?;
        Ok(client)
    }

    pub async fn subscribe(&mut self, channel: &str) -> Result<(), Error> {
        self.send_command(Command {
            subscribe: Some(Subscribe {
                channel: channel.into(),
            }),
            ..Default::default()
        })
        .await
    }

    pub async fn unsubscribe(&mut self, channel: &str) -> Result<(), Error> {
        self.send_command(Command {
            unsubscribe: Some(Subscribe {
                channel: channel.into(),
            }),
            ..Default::default()
        })
        .await
    }

    pub async fn publish(
        &mut self,
        channel: &str,
        action: &str,
        payload: Value,
    ) -> Result<(), Error> {
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::Transport)?
            .as_millis() as u64;
        let message = json!({
            "id": uuid::Uuid::new_v4().to_string(),
            "type": "notify",
            "timestamp": millis,
            "serviceType": channel,
            "actionType": action,
            "payload": payload,
        });
        self.send_command(Command {
            publish: Some(Publish {
                channel: channel.into(),
                data: serde_json::to_vec(&message).map_err(|_| Error::Transport)?,
            }),
            ..Default::default()
        })
        .await
    }

    pub async fn next_event(&mut self) -> Result<Event, Error> {
        if let Some(event) = self.events.pop_front() {
            return Ok(event);
        }
        loop {
            let reply = self.next_reply().await?;
            if let Some(event) = unpack(reply)? {
                return Ok(event);
            }
        }
    }

    async fn send_command(&mut self, mut command: Command) -> Result<(), Error> {
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let id = self.next_id;
        command.id = id;
        tokio::time::timeout(COMMAND_TIMEOUT, async {
            self.send(command).await?;
            loop {
                let reply = self.next_reply().await?;
                if reply.id == id {
                    return match reply.error {
                        Some(error) => Err(Error::Realtime(error.code)),
                        None => Ok(()),
                    };
                }
                if let Some(event) = unpack(reply)? {
                    if self.events.len() >= MAX_PENDING {
                        return Err(Error::InvalidResponse);
                    }
                    self.events.push_back(event);
                }
            }
        })
        .await
        .map_err(|_| Error::Transport)?
    }

    async fn send(&mut self, command: Command) -> Result<(), Error> {
        self.socket
            .send(Message::Binary(
                command.encode_length_delimited_to_vec().into(),
            ))
            .await
            .map_err(|_| Error::Transport)
    }

    async fn next_reply(&mut self) -> Result<Reply, Error> {
        loop {
            if let Some(reply) = self.replies.pop_front() {
                if reply.id == 0 && reply.push.is_none() {
                    self.send(Command::default()).await?;
                } else {
                    return Ok(reply);
                }
            } else {
                match self.socket.next().await {
                    Some(Ok(Message::Binary(data))) => {
                        let mut cursor = data.as_ref();
                        while !cursor.is_empty() {
                            if self.replies.len() >= MAX_PENDING {
                                return Err(Error::InvalidResponse);
                            }
                            let reply = Reply::decode_length_delimited(&mut cursor)
                                .map_err(|_| Error::InvalidResponse)?;
                            self.replies.push_back(reply);
                        }
                    }
                    Some(Ok(Message::Ping(_))) => {
                        self.socket.flush().await.map_err(|_| Error::Transport)?;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    _ => return Err(Error::Transport),
                }
            }
        }
    }
}

fn unpack(reply: Reply) -> Result<Option<Event>, Error> {
    let Some(push) = reply.push else {
        return Ok(None);
    };
    if let Some(error) = push.disconnect {
        return Err(Error::Realtime(error.code));
    }
    let Some(publication) = push.publication else {
        return Ok(None);
    };
    let Ok(mut event) = serde_json::from_slice::<Event>(&publication.data) else {
        return Ok(None);
    };
    event.channel = push.channel;
    Ok(Some(event))
}
