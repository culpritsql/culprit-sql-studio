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
    /// When the read was recorded, right before it started.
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
    pub host: Option<RecoveryLabel>,
    #[serde(deserialize_with = "required_admission_field")]
    pub port: Option<u16>,
    #[serde(deserialize_with = "required_admission_field")]
    pub database: Option<RecoveryLabel>,
    pub transport: RecoveryTransport,
}

impl SavedAdmissionTarget {
    fn is_valid(&self) -> bool {
        self.host.as_ref().is_none_or(RecoveryLabel::is_valid)
            && self.database.as_ref().is_none_or(RecoveryLabel::is_valid)
            && self.transport.is_valid()
            && culprit_model::ids::valid_evidence_key(self.engine.as_str())
            && culprit_model::ids::ConnectionName::parse(&self.route.connection_id).is_ok()
            && culprit_model::ids::ConnectionName::parse(&self.route.name).is_ok()
            && culprit_model::valid_digest(&self.route.revision)
    }
}

/// A safe display projection of an opaque configured label.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum RecoveryLabel {
    Named { label: String },
    Masked,
}

impl RecoveryLabel {
    pub fn from_configured(value: &str) -> Option<Self> {
        if value.is_empty() {
            None
        } else if safe_label(value) {
            Some(Self::Named { label: value.to_owned() })
        } else {
            Some(Self::Masked)
        }
    }

    fn is_valid(&self) -> bool {
        match self {
            Self::Named { label } => safe_label(label),
            Self::Masked => true,
        }
    }
}

fn safe_label(label: &str) -> bool {
    const MAX_TARGET_LABEL_BYTES: usize = 2048;
    let path_on_drive = matches!(label.as_bytes(), [drive, b':', b'/' | b'\\', ..] if drive.is_ascii_alphabetic());
    !label.trim().is_empty()
        && label.len() <= MAX_TARGET_LABEL_BYTES
        && !label.chars().any(char::is_control)
        // Any whole address or connection string stays out, and so does a name with a password in it.
        && !label.contains("://")
        && (!label.contains(':') || path_on_drive || label.parse::<std::net::Ipv6Addr>().is_ok())
        && !label.contains([';', '='])
        && matches!(culprit_model::without_secrets(label), std::borrow::Cow::Borrowed(_))
}

/// Selected route configuration. An SSH name may be an OpenSSH alias.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum RecoveryTransport {
    Direct {
        draft: bool,
    },
    Ssh {
        draft: bool,
        jump: RecoveryLabel,
        #[serde(deserialize_with = "required_admission_field")]
        port: Option<u16>,
    },
}

impl RecoveryTransport {
    pub fn uses_draft(&self) -> bool {
        match self {
            Self::Direct { draft } | Self::Ssh { draft, .. } => *draft,
        }
    }

    fn is_valid(&self) -> bool {
        match self {
            Self::Direct { .. } => true,
            Self::Ssh { jump, port, .. } => jump.is_valid() && *port != Some(0),
        }
    }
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
            && match self {
                Self::Saved { target, test } => {
                    target.is_valid() && target.transport.uses_draft() == (*test == Some(ConnectionTestKind::Ssh))
                }
                Self::Draft { .. } => true,
            }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScanRecoveryStatus {
    pub record: CollectionAdmissionRecord,
    pub current_target: CurrentRecoveryTarget,
    pub can_retry: bool,
}

/// Best-effort description of the current declaration for the journal's saved ID.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum CurrentRecoveryTarget {
    Known { name: String, matches_original: bool },
    Absent,
    Unknown,
}

/// Scheduling purpose shared by native read declarations and their public recipe descriptors.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum RecipePurpose {
    Baseline,
    Investigation,
    /// The schedule reads it, and a question may ask for it too.
    Both,
}

impl RecipePurpose {
    /// Whether a read that was declared for this may be used for `asked`.
    pub const fn serves(self, asked: Self) -> bool {
        match (self, asked) {
            (Self::Both, _) | (Self::Baseline, Self::Baseline) | (Self::Investigation, Self::Investigation) => true,
            (Self::Baseline | Self::Investigation, _) => false,
        }
    }
}

/// An observed gap in the evidence required to qualify a source recipe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "kebab-case")]
pub enum RecipeQualificationGap {
    NativeMeasurementsUnavailable,
    PartialNativeMeasurementWindow,
    NativeGrantEvidenceUnavailable,
    ActiveCancellationUnproved,
    UnsupportedNativeProfile,
    NativePolicyRejected,
    SourceNotComplete,
    ConnectionChanged,
    ApprovalRetired,
}
