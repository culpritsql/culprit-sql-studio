//! An engine that saves its settings in two formats: its server's and that of a hosting service, which hides the version.
use super::{OwnSettings, describe_server, product_version};
use crate::test_support::profile;
use culprit_model::{Platform, ServerInfo, catalog::Setting, products::ProductDescriptor};
use culprit_protocol::{NativeReadContext, SourcePartition, settings::SettingObservation};

#[derive(Clone, Copy)]
enum Saved {
    Server,
    Hosted,
    /// Its product belongs to another engine.
    Foreign,
}

impl OwnSettings for Saved {
    fn project(self, _: &SettingObservation) -> Option<Setting> {
        None
    }

    /// Takes every text, so that only the shared rule can refuse one.
    fn product_version(self, version: &str) -> Option<(&'static str, String)> {
        let product = match self {
            Self::Server | Self::Hosted => "fixture",
            Self::Foreign => "somebody-elses",
        };
        Some((product, format!("{version}.0")))
    }

    fn product_label(self, product: &ProductDescriptor, version: &str) -> String {
        match self {
            Self::Hosted => format!("Hosted {}", product.label),
            _ => format!("{} {version}", product.label),
        }
    }

    fn platform(self) -> Option<Platform> {
        None
    }

    fn partition(self, _: &NativeReadContext) -> Option<&SourcePartition> {
        None
    }

    fn governs(self, _: &SettingObservation, _: Option<bool>) -> Option<bool> {
        None
    }
}

fn unnamed() -> ServerInfo {
    ServerInfo {
        engine: profile::ID,
        product: "unknown".into(),
        version: "unknown".into(),
        edition: None,
        cloud: None,
        platform: None,
        database: "shop".into(),
        database_size_bytes: None,
        started_at: None,
        read_only_session: true,
        capabilities: Vec::new(),
        missing: Vec::new(),
    }
}

#[test]
fn the_saved_format_says_what_the_server_is_called() {
    for (format, product) in [(Saved::Server, "Database 20.0"), (Saved::Hosted, "Hosted Database")] {
        let mut server = unnamed();
        assert!(describe_server(format, "20", &mut server, profile::engine()));
        assert_eq!((server.product.as_str(), server.version.as_str()), (product, "20.0"));
        assert_eq!(server.database, "shop");
    }
}

#[test]
fn a_server_keeps_its_name_when_the_settings_cant_tell_it() {
    let longest = "9".repeat(128);
    assert!(product_version(Saved::Server, &longest).is_some());
    for (format, version) in
        [(Saved::Server, ""), (Saved::Server, "２０"), (Saved::Server, &format!("{longest}9")), (Saved::Foreign, "20")]
    {
        let mut server = unnamed();
        assert!(!describe_server(format, version, &mut server, profile::engine()), "{version:?}");
        assert_eq!((server.product.as_str(), server.version.as_str()), ("unknown", "unknown"));
    }
}
