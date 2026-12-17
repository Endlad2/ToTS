//! Dion session storage

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use thiserror::Error;
use tokio::fs;

#[derive(Debug, Error)]
pub enum DionStorageError {
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    SerializationError(#[from] serde_json::Error),

    #[error("Path error: {0}")]
    PathError(String),
}

/// Configuration stored on disk
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DionStoredConfig {
    pub authorization_id: Option<String>,
    pub token: Option<String>,
    pub expires_at: Option<i64>,
    pub region: Option<String>,
    pub use_srtp: bool,
    pub custom_turn_server: Option<String>,
}

/// Storage trait for Dion session persistence
#[async_trait]
pub trait DionStorage: Send + Sync {
    async fn load_config(&self) -> Result<DionStoredConfig, DionStorageError>;
    async fn save_config(&self, config: &DionStoredConfig) -> Result<(), DionStorageError>;
    async fn clear(&self) -> Result<(), DionStorageError>;
}

/// File-based storage implementation
pub struct FileStorage {
    path: PathBuf,
}

impl FileStorage {
    pub fn new(base_dir: PathBuf) -> Result<Self, DionStorageError> {
        let path = base_dir.join("dion-session.json");
        Ok(Self { path })
    }

    pub fn with_custom_path(path: PathBuf) -> Self {
        Self { path }
    }
}

#[async_trait]
impl DionStorage for FileStorage {
    async fn load_config(&self) -> Result<DionStoredConfig, DionStorageError> {
        if !self.path.exists() {
            return Ok(DionStoredConfig::default());
        }
        let content = fs::read_to_string(&self.path).await?;
        let config = serde_json::from_str(&content)?;
        Ok(config)
    }

    async fn save_config(&self, config: &DionStoredConfig) -> Result<(), DionStorageError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).await?;
        }
        let content = serde_json::to_string_pretty(config)?;
        fs::write(&self.path, content).await?;
        Ok(())
    }

    async fn clear(&self) -> Result<(), DionStorageError> {
        if self.path.exists() {
            fs::remove_file(&self.path).await?;
        }
        Ok(())
    }
}

/// In-memory storage for testing
#[cfg(test)]
pub struct MemoryStorage {
    config: std::sync::RwLock<DionStoredConfig>,
}

#[cfg(test)]
impl MemoryStorage {
    pub fn new() -> Self {
        Self {
            config: std::sync::RwLock::new(DionStoredConfig::default()),
        }
    }
}

#[cfg(test)]
#[async_trait]
impl DionStorage for MemoryStorage {
    async fn load_config(&self) -> Result<DionStoredConfig, DionStorageError> {
        Ok(self.config.read().unwrap().clone())
    }

    async fn save_config(&self, config: &DionStoredConfig) -> Result<(), DionStorageError> {
        *self.config.write().unwrap() = config.clone();
        Ok(())
    }

    async fn clear(&self) -> Result<(), DionStorageError> {
        *self.config.write().unwrap() = DionStoredConfig::default();
        Ok(())
    }
}

/// Android SharedPreferences storage (for mobile)
#[cfg(feature = "mobile")]
pub struct AndroidStorage {
    prefs: android_shared_preferences::SharedPreferences,
}

#[cfg(feature = "mobile")]
impl AndroidStorage {
    pub fn new(context: &android_content::Context) -> Result<Self, DionStorageError> {
        let prefs = android_shared_preferences::SharedPreferences::new(context, "dion_session")
            .map_err(|e| DionStorageError::PathError(e.to_string()))?;
        Ok(Self { prefs })
    }
}

#[cfg(feature = "mobile")]
#[async_trait]
impl DionStorage for AndroidStorage {
    async fn load_config(&self) -> Result<DionStoredConfig, DionStorageError> {
        let json = self.prefs.get_string("config", "{}").await?;
        Ok(serde_json::from_str(&json)?)
    }

    async fn save_config(&self, config: &DionStoredConfig) -> Result<(), DionStorageError> {
        let json = serde_json::to_string(config)?;
        self.prefs.put_string("config", &json).await?;
        Ok(())
    }

    async fn clear(&self) -> Result<(), DionStorageError> {
        self.prefs.clear().await?;
        Ok(())
    }
}