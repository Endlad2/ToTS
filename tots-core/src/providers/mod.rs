use crate::{config::ProviderName, Error, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IceServer {
    pub urls: Vec<String>,
    pub username: Option<String>,
    pub credential: Option<String>,
}
/// Workers that may share one TURN credential unless a provider says otherwise.
///
/// 27 is the coturn `user-quota` of the documented private deployment. A
/// provider-issued assignment has its own relay-side quota, so a provider that
/// knows its limit publishes it in [`ProviderBootstrap::workers_per_credential`].
pub const DEFAULT_WORKERS_PER_CREDENTIAL: usize = 27;

#[derive(Clone, Debug)]
pub struct ProviderBootstrap {
    pub turn: Vec<crate::transport::turn::TurnCredentials>,
    pub stun_urls: Vec<String>,
    pub signalling: Value,
    /// Simultaneous allocations one TURN credential accepts on its relay.
    pub workers_per_credential: usize,
}

impl Default for ProviderBootstrap {
    fn default() -> Self {
        Self {
            turn: Vec::new(),
            stun_urls: Vec::new(),
            signalling: Value::Null,
            workers_per_credential: DEFAULT_WORKERS_PER_CREDENTIAL,
        }
    }
}

#[async_trait]
pub trait Provider: Send + Sync {
    async fn bootstrap(&self, data: &Value) -> Result<ProviderBootstrap>;
    async fn connect_native(
        &self,
        _data: &Value,
    ) -> Result<Option<std::sync::Arc<dyn crate::transport::DatagramPath>>> {
        Ok(None)
    }
    async fn cleanup(&self, _data: &Value, _bootstrap: &ProviderBootstrap) -> Result<()> {
        Ok(())
    }
}

#[path = "../../../Providers/native_channel.rs"]
pub(crate) mod native_channel;
#[path = "../../../Providers/cups.rs"]
pub mod cups;
#[path = "../../../Providers/dion.rs"]
pub mod dion;
#[path = "../../../Providers/jazz.rs"]
pub mod jazz;
#[path = "../../../Providers/mail_docs.rs"]
pub mod mail_docs;
#[path = "../../../Providers/max.rs"]
pub mod max;
#[path = "../../../Providers/max_browser.rs"]
pub mod max_browser;
#[path = "../../../Providers/telemost.rs"]
pub mod telemost;
#[path = "../../../Providers/vk.rs"]
pub mod vk;
#[path = "../../../Providers/ya_docs.rs"]
pub mod ya_docs;
#[path = "../../../Providers/wb_chat.rs"]
pub mod wb_chat;
#[path = "../../../Providers/workspace.rs"]
pub mod workspace;
pub mod mine_turns;
pub mod turn_workers;

pub fn make_provider(name: &ProviderName) -> Result<Box<dyn Provider>> {
    match name {
        ProviderName::Vk => Ok(Box::new(vk::VkProvider)),
        ProviderName::Jazz => Ok(Box::new(jazz::JazzProvider)),
        ProviderName::YaDocs => Ok(Box::new(ya_docs::YaDocsProvider)),
        ProviderName::MailDocs => Ok(Box::new(mail_docs::MailDocsProvider)),
        ProviderName::Cups => Ok(Box::new(cups::CupsProvider)),
        ProviderName::Max => Ok(Box::new(max::MaxProvider)),
        ProviderName::Telemost => Ok(Box::new(telemost::TelemostProvider)),
        ProviderName::WbChat => Ok(Box::new(wb_chat::WbChatProvider)),
        ProviderName::Workspace => Ok(Box::new(workspace::WorkspaceProvider)),
        ProviderName::MineTurns => Ok(Box::new(mine_turns::MineTurnsProvider)),
        ProviderName::Dion => Ok(Box::new(dion::DionProvider::new())),
        ProviderName::Unknown => Err(Error::Provider("unknown provider".into())),
    }
}
