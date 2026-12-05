//! Inspectable local source ownership. A route association is never native database identity.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum ConnectionTestKind {
    Settings,
    Ssh,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum SourceAdmissionRoute {
    SavedConnection { name: String },
    UnsavedConnectionTest { invocation_id: String },
    SavedConnectionTest { name: String, test: ConnectionTestKind },
}
impl SourceAdmissionRoute {
    pub fn is_valid(&self) -> bool {
        match self {
            Self::SavedConnection { name } | Self::SavedConnectionTest { name, .. } => {
                !name.is_empty() && name.len() <= 512 && name.trim() == name && !name.chars().any(char::is_control)
            }
            Self::UnsavedConnectionTest { invocation_id } => {
                invocation_id.len() == 32
                    && invocation_id.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            }
        }
    }
    pub fn matches_observation(&self, observation_id: &str) -> bool {
        self.is_valid()
            && match self {
                Self::UnsavedConnectionTest { invocation_id } => invocation_id == observation_id,
                _ => true,
            }
    }
    pub fn saved_connection(&self) -> Option<&str> {
        match self {
            Self::SavedConnection { name } | Self::SavedConnectionTest { name, .. } => Some(name),
            Self::UnsavedConnectionTest { .. } => None,
        }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CollectionAdmissionStatus {
    #[serde(deserialize_with = "required_admission_field")]
    pub observation_id: Option<String>,
    #[serde(deserialize_with = "required_admission_field")]
    pub route: Option<SourceAdmissionRoute>,
    pub source_quiescence_required: bool,
}
fn required_admission_field<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    reader: D,
) -> std::result::Result<Option<T>, D::Error> {
    Option::<T>::deserialize(reader)
}

/// The pending record as it was written, including the original saved target when present.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CollectionAdmissionRecord {
    pub status: CollectionAdmissionStatus,
    #[serde(deserialize_with = "required_admission_field")]
    pub original_target: Option<SavedAdmissionTarget>,
    /// Last write to the pending record, when the filesystem supplies a timestamp.
    #[ts(type = "number | null")]
    pub recorded_at_unix_seconds: Option<u64>,
}

/// The saved row and revision captured for a scan. The name is its alias at capture.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScanRecoveryRoute {
    pub connection_id: String,
    pub name: String,
    pub revision: String,
}

/// The configured logical destination. No connection string, driver options, login or credentials.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SavedAdmissionTarget {
    pub route: ScanRecoveryRoute,
    pub engine: culprit_model::EngineId,
    #[serde(deserialize_with = "required_admission_field")]
    pub host: Option<String>,
    #[serde(deserialize_with = "required_admission_field")]
    pub port: Option<u16>,
    #[serde(deserialize_with = "required_admission_field")]
    pub database: Option<String>,
}

impl SavedAdmissionTarget {
    fn is_valid(&self) -> bool {
        (self.host.is_some() || self.database.is_some())
            && self.host.as_deref().is_none_or(|host| {
                valid_target_label(host) && (host.starts_with(['/', '~']) || !host.contains(['@', ';', '=', '?', '#']))
            })
            && self.database.as_deref().is_none_or(valid_target_label)
            && culprit_model::ids::valid_evidence_key(self.engine.as_str())
            && culprit_model::ids::ConnectionName::parse(&self.route.connection_id).is_ok()
            && culprit_model::ids::ConnectionName::parse(&self.route.name).is_ok()
            && culprit_model::valid_digest(&self.route.revision)
    }
}

fn valid_target_label(value: &str) -> bool {
    const MAX_TARGET_LABEL_BYTES: usize = 2048;
    !value.trim().is_empty()
        && value.len() <= MAX_TARGET_LABEL_BYTES
        && !value.chars().any(char::is_control)
        && !value.contains("://")
}

/// Durable admission only. Acquisition reports keep their alias-only association.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SourceAdmissionStart {
    Saved {
        target: SavedAdmissionTarget,
        #[serde(deserialize_with = "required_admission_field")]
        test: Option<ConnectionTestKind>,
    },
    Draft {
        invocation_id: String,
    },
}

impl SourceAdmissionStart {
    pub fn association(&self) -> SourceAdmissionRoute {
        match self {
            Self::Saved { target, test: Some(test) } => {
                SourceAdmissionRoute::SavedConnectionTest { name: target.route.name.clone(), test: *test }
            }
            Self::Saved { target, test: None } => {
                SourceAdmissionRoute::SavedConnection { name: target.route.name.clone() }
            }
            Self::Draft { invocation_id } => {
                SourceAdmissionRoute::UnsavedConnectionTest { invocation_id: invocation_id.clone() }
            }
        }
    }

    pub fn saved_target(&self) -> Option<&SavedAdmissionTarget> {
        match self {
            Self::Saved { target, .. } => Some(target),
            Self::Draft { .. } => None,
        }
    }

    pub fn matches_observation(&self, observation_id: &str) -> bool {
        self.association().matches_observation(observation_id)
            && self.saved_target().is_none_or(SavedAdmissionTarget::is_valid)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScanRecoveryStatus {
    pub record: CollectionAdmissionRecord,
    pub current_name: Option<String>,
    pub can_retry: bool,
}
