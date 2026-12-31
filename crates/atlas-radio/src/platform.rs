use crate::adapter::AdapterInfo;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformCapabilities {
    pub os: &'static str,
    pub arch: &'static str,
    pub internal_wifi_monitor_mode: bool,
    pub usb_monitor_backend: &'static str,
    pub simulation_available: bool,
    pub native_usb_capture: bool,
}

pub fn current_platform() -> PlatformCapabilities {
    PlatformCapabilities {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        internal_wifi_monitor_mode: false,
        usb_monitor_backend: "planned (RTL8812BU/T3U first)",
        simulation_available: true,
        native_usb_capture: false,
    }
}

/// Best-effort native adapter discovery without opening any radio.
/// Linux reads `/sys/class/net`; macOS and Windows return an empty list until
/// their native USB backends land.
pub fn discover_native_adapters() -> Vec<AdapterInfo> {
    #[cfg(target_os = "linux")]
    {
        use atlas_core::Band;
        use std::fs;
        use std::path::Path;

        let mut adapters = Vec::new();
        if let Ok(entries) = fs::read_dir("/sys/class/net") {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if !Path::new(&path.join("wireless")).exists()
                    && !Path::new(&path.join("phy80211")).exists()
                {
                    continue;
                }
                let driver = fs::read_link(path.join("device/driver"))
                    .ok()
                    .and_then(|target| {
                        target
                            .file_name()
                            .map(|name| name.to_string_lossy().to_string())
                    });
                adapters.push(AdapterInfo {
                    id: name.clone(),
                    name: format!("Linux wireless interface {name}"),
                    backend: "linux-sysfs".to_string(),
                    vendor_id: None,
                    product_id: None,
                    driver,
                    monitor_mode: false,
                    injection: false,
                    bands: vec![Band::Ghz24, Band::Ghz5],
                });
            }
        }
        adapters
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_platform_reports_honest_capabilities() {
        let platform = current_platform();
        assert!(!platform.os.is_empty());
        assert!(!platform.arch.is_empty());
        assert!(!platform.internal_wifi_monitor_mode);
        assert!(platform.simulation_available);
        assert!(!platform.native_usb_capture);
        assert_eq!(platform.os, std::env::consts::OS);
    }

    #[test]
    fn native_discovery_does_not_claim_adapters_on_non_linux() {
        let adapters = discover_native_adapters();
        #[cfg(not(target_os = "linux"))]
        assert!(adapters.is_empty());
        #[cfg(target_os = "linux")]
        for adapter in adapters {
            assert!(!adapter.id.is_empty());
            assert_eq!(adapter.backend, "linux-sysfs");
        }
    }
}
