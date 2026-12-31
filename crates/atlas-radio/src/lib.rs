//! Radio and platform abstraction for WiFi Atlas.
//!
//! Native USB monitor-mode backends land here; all non-hardware code can use
//! [`SimulatedRadio`] so tests and demos run on every platform.

pub mod adapter;
pub mod platform;
pub mod sim;

pub use adapter::{AdapterInfo, RadioBackend, RadioError};
pub use platform::{current_platform, discover_native_adapters, PlatformCapabilities};
pub use sim::SimulatedRadio;
