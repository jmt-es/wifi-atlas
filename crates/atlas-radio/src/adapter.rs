use atlas_core::{AccessPoint, Band};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterInfo {
    pub id: String,
    pub name: String,
    pub backend: String,
    pub vendor_id: Option<u16>,
    pub product_id: Option<u16>,
    pub driver: Option<String>,
    pub monitor_mode: bool,
    pub injection: bool,
    pub bands: Vec<Band>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RadioError {
    #[error("radio backend does not support {0}")]
    Unsupported(&'static str),
    #[error("invalid channel {0} (expected 1..=233)")]
    InvalidChannel(u8),
    #[error("radio error: {0}")]
    Backend(String),
}

pub trait RadioBackend {
    fn info(&self) -> AdapterInfo;

    fn scan(&mut self) -> Result<Vec<AccessPoint>, RadioError>;

    fn set_channel(&mut self, channel: u8) -> Result<(), RadioError> {
        if (1..=233).contains(&channel) {
            Ok(())
        } else {
            Err(RadioError::InvalidChannel(channel))
        }
    }
}
