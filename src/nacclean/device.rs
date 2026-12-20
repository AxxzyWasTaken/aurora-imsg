//! Device properties consumed by NAC (`src/nac_direct.rs` and `src/nac.rs`).
//!
//! On Apple hardware, `IMDAppleServices` gathers these fields via IOKit
//! registry walks, DiskArbitration (`DADiskDescriptionVolumeUUIDKey`), and
//! `sysctl` (`hw.model`, `kern.osversion`). On non-Apple hosts, callers supply
//! the values through [`DeviceProperties`]. No code here queries host hardware.

use std::collections::HashMap;

/// Device properties used by NAC. All values are treated as opaque bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceProperties {
    /// Volume UUID of the root disk (e.g. `DADiskDescriptionVolumeUUIDKey`).
    pub root_disk_uuid: Vec<u8>,
    /// IOKit registry properties keyed by name (serial, board-id, model, …).
    /// Values may be strings (UTF-8) or raw bytes.
    pub iokit: HashMap<String, Vec<u8>>,
}

impl DeviceProperties {
    /// Empty property set.
    pub fn new() -> Self {
        Self::default()
    }
    /// Builder: set the root disk volume UUID (as bytes, no trailing NUL).
    pub fn with_root_disk_uuid(mut self, uuid: impl Into<Vec<u8>>) -> Self {
        self.root_disk_uuid = uuid.into();
        self
    }
    /// Insert one IOKit registry property (name -> raw value bytes).
    pub fn set_iokit(&mut self, key: impl Into<String>, value: impl Into<Vec<u8>>) -> &mut Self {
        self.iokit.insert(key.into(), value.into());
        self
    }
}

/// Load the default hardware property set used by offline NAC tests and defaults.
pub fn golden_device_properties() -> DeviceProperties {
    use base64::Engine;
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/fixtures/nac/fixture.json")).unwrap();
    let mut device = DeviceProperties::new();
    let dp = &fixture["device_props"];
    device.root_disk_uuid = dp["root_disk_uuid"].as_str().unwrap().as_bytes().to_vec();
    for (key, value) in dp["iokit"].as_object().unwrap() {
        let bytes = match value {
            serde_json::Value::String(text) => text.as_bytes().to_vec(),
            serde_json::Value::Object(object) => base64::engine::general_purpose::STANDARD
                .decode(object["__b64__"].as_str().unwrap())
                .unwrap(),
            _ => continue,
        };
        device.set_iokit(key, bytes);
    }
    device
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_device_properties_populates_disk_and_iokit() {
        let dp = golden_device_properties();
        assert!(!dp.root_disk_uuid.is_empty(), "disk UUID must be populated");
        assert!(!dp.iokit.is_empty(), "iokit props must be populated");
    }
}
