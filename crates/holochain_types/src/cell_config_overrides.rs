//! Cell configuration overrides module.
//!
//! This module defines structures and functions for overriding
//! Cell configuration settings in Holochain applications.

/// Overrides for Cell configuration settings.
///
/// This struct holds optional override values for Cell configurations
/// such as bootstrap URLs, relay server URLs, and authentication material.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CellConfigOverrides {
    /// URL of the bootstrap server to use for all Cells created
    /// for an app. If not overridden, the bootstrap server
    /// specified in the conductor config file will be used.
    pub bootstrap_url: Option<String>,
    /// URL of the relay server to use for all Cells created
    /// for an app. If not overridden, the relay server
    /// specified in the conductor config file will be used.
    pub relay_url: Option<String>,
    /// Base64-encoded authentication material for bootstrap services.
    /// If not overridden, the auth material specified in the conductor
    /// config file will be used.
    pub base64_auth_material: Option<String>,

    /// Standard base64 authentication material for this space's relay.
    ///
    /// Kitsune2 honours `auth_material_relay_base64` only inside a per-space
    /// config override. The same field on the global module config is ignored.
    /// The conductor-wide relay credential stays on the transport builder so
    /// the default space can still use it; setting this does not clear it.
    ///
    /// When `relay_url` is set and this is `None`, the space reuses
    /// `base64_auth_material` (the gated bootstrap and relay share one login).
    /// When `relay_url` is unset, this value is not applied.
    pub base64_relay_auth_material: Option<String>,
}

impl CellConfigOverrides {
    /// Check if any override is set.
    ///
    /// Returns `true` if at least one override field is [`Some`], otherwise returns `false`.
    pub fn is_overriding(&self) -> bool {
        self.bootstrap_url.is_some()
            || self.relay_url.is_some()
            || self.base64_auth_material.is_some()
            || self.base64_relay_auth_material.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_should_tell_whether_is_overriding() {
        let overrides = CellConfigOverrides {
            bootstrap_url: None,
            relay_url: None,
            base64_auth_material: None,
            base64_relay_auth_material: None,
        };
        assert!(!overrides.is_overriding());

        let overrides = CellConfigOverrides {
            bootstrap_url: Some("http://localhost:1234".to_string()),
            relay_url: None,
            base64_auth_material: None,
            base64_relay_auth_material: None,
        };
        assert!(overrides.is_overriding());

        let overrides = CellConfigOverrides {
            bootstrap_url: None,
            relay_url: Some("ws://localhost:5678".to_string()),
            base64_auth_material: None,
            base64_relay_auth_material: None,
        };
        assert!(overrides.is_overriding());

        let overrides = CellConfigOverrides {
            bootstrap_url: Some("http://localhost:1234".to_string()),
            relay_url: Some("ws://localhost:5678".to_string()),
            base64_auth_material: None,
            base64_relay_auth_material: None,
        };
        assert!(overrides.is_overriding());

        let overrides = CellConfigOverrides {
            bootstrap_url: None,
            relay_url: None,
            base64_auth_material: Some("dGVzdA==".to_string()),
            base64_relay_auth_material: None,
        };
        assert!(overrides.is_overriding());

        let overrides = CellConfigOverrides {
            bootstrap_url: None,
            relay_url: None,
            base64_auth_material: None,
            base64_relay_auth_material: Some("cmVsYXk=".to_string()),
        };
        assert!(overrides.is_overriding());
    }
}
