use std::collections::BTreeSet;

use culprit_model::{ErrorCode, SourceState, StateSourceCoverage, valid_digest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{CONTEXT, HISTORY, JOBS, MAX_ROWS, SOURCES, STEPS};
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum MssqlAgentObject {
    Jobs,
    Steps,
    History,
    Activity,
    Sessions,
    Services,
}
impl MssqlAgentObject {
    pub fn native_name(self) -> &'static str {
        match self {
            Self::Jobs => "msdb.dbo.sysjobs",
            Self::Steps => "msdb.dbo.sysjobsteps",
            Self::History => "msdb.dbo.sysjobhistory",
            Self::Activity => "msdb.dbo.sysjobactivity",
            Self::Sessions => "msdb.dbo.syssessions",
            Self::Services => "sys.dm_server_services",
        }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum MssqlAgentAccess {
    Available,
    PermissionDenied,
    Unreported,
    UnsupportedColumns,
    NotApplicable,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MssqlAgentCapability {
    pub object: MssqlAgentObject,
    pub access: MssqlAgentAccess,
    pub columns_sha256: Option<String>,
    pub object_id: Option<String>,
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum MssqlAgentAvailability {
    Supported,
    NotApplicable,
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum MssqlAgentVisibility {
    Sysadmin,
    ExplicitSelect,
    Unknown,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum MssqlAgentMetadataRecheck {
    NotRead,
    Unchanged,
    Changed,
    Unavailable { error_code: ErrorCode },
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MssqlAgentJobsMetadata {
    pub engine_edition: u32,
    pub major_version: u32,
    pub availability: MssqlAgentAvailability,
    pub visibility: MssqlAgentVisibility,
    pub capabilities: Vec<MssqlAgentCapability>,
    /// A bounded retained tail, never a promised retention period or complete execution history.
    pub history_limit: u32,
    /// Preserve the original discovery used to interpret the rows; final denial never rewrites that original.
    pub recheck: MssqlAgentMetadataRecheck,
}
impl MssqlAgentJobsMetadata {
    pub(super) fn version(&self) -> culprit_model::Result<crate::SqlServerVersion> {
        crate::SqlServerVersion::from_native(self.engine_edition.into(), self.major_version)
    }

    pub fn capability(&self, object: MssqlAgentObject) -> Option<&MssqlAgentCapability> {
        self.capabilities.iter().find(|capability| capability.object == object)
    }
    /// Whether the login may read this object. A table then shows it every row: only the procedures of Agent and
    /// `sysjobs_view` hide the jobs of others.
    pub fn available(&self, object: MssqlAgentObject) -> bool {
        self.capability(object).is_some_and(|capability| capability.access == MssqlAgentAccess::Available)
    }
    pub fn is_valid(&self) -> bool {
        let Ok(version) = self.version() else { return false };
        let mut objects = BTreeSet::new();
        version.supports_catalog()
            && (1..=MAX_ROWS).contains(&self.history_limit)
            && self.capabilities.len() == 6
            && self.capabilities.iter().all(|capability| {
                objects.insert(capability.object)
                    && capability.columns_sha256.as_ref().is_none_or(|hash| valid_digest(hash))
                    && capability.object_id.as_ref().is_none_or(|value| nonzero_i32(value))
                    && (capability.access != MssqlAgentAccess::Available
                        || capability.columns_sha256.is_some() && capability.object_id.is_some())
            })
            && match self.availability {
                MssqlAgentAvailability::Supported => {
                    version.engine_edition().supports_agent()
                        && self
                            .capabilities
                            .iter()
                            .all(|capability| capability.access != MssqlAgentAccess::NotApplicable)
                }
                MssqlAgentAvailability::NotApplicable => {
                    version.engine_edition().agent_not_applicable()
                        && self.visibility == MssqlAgentVisibility::Unknown
                        && self.capabilities.iter().all(|capability| {
                            capability.access == MssqlAgentAccess::NotApplicable
                                && capability.columns_sha256.is_none()
                                && capability.object_id.is_none()
                        })
                }
            }
    }

    pub fn matches_partition(
        &self,
        target: &culprit_protocol::CollectionTarget,
        partition: &culprit_protocol::SourcePartition,
    ) -> bool {
        use culprit_model::SharedResourceKind;
        use culprit_protocol::{CollectionTarget, SourcePartition};
        let Ok(version) = self.version() else { return false };
        if target.engine() != crate::ID || !partition.is_valid_for(target) {
            return false;
        }
        match (target, partition) {
            (CollectionTarget::Database(_), SourcePartition::Target) if version.is_azure_database() => {
                self.availability == MssqlAgentAvailability::NotApplicable
            }
            (
                CollectionTarget::Shared(target),
                SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) },
            ) => version.is_local_instance() && target.kind == SharedResourceKind::Instance && target == member,
            _ => false,
        }
    }

    pub fn matches_sources(&self, records: u32, sources: &[StateSourceCoverage]) -> bool {
        self.is_valid()
            && records <= MAX_ROWS
            && sources.len() == SOURCES.len()
            && sources.iter().all(StateSourceCoverage::is_valid)
            && sources.iter().map(|source| u64::from(source.records)).sum::<u64>() == u64::from(records)
            && sources.iter().map(|source| source.source.as_str()).collect::<BTreeSet<_>>()
                == SOURCES.into_iter().collect()
            && match self.availability {
                MssqlAgentAvailability::NotApplicable => {
                    records == 0 && sources.iter().all(|source| source.state == SourceState::NotApplicable)
                }
                MssqlAgentAvailability::Supported => self.coverage_matches_capabilities(sources),
            }
    }

    fn coverage_matches_capabilities(&self, sources: &[StateSourceCoverage]) -> bool {
        sources.iter().all(|source| {
            if source.source == HISTORY && source.records > self.history_limit
                || source.source == CONTEXT && source.records > 2
            {
                return false;
            }
            let available = match source.source.as_str() {
                JOBS => self.available(MssqlAgentObject::Jobs),
                STEPS => self.available(MssqlAgentObject::Steps),
                HISTORY => self.available(MssqlAgentObject::History),
                CONTEXT => self.available(MssqlAgentObject::Sessions) || self.available(MssqlAgentObject::Services),
                _ => false,
            };
            if !available {
                return source.records == 0 && !source.complete_scope && source.state == SourceState::Unavailable;
            }
            !source.complete_scope
                || self.recheck == MssqlAgentMetadataRecheck::Unchanged
                    && source.source != HISTORY
                    && (source.source != CONTEXT
                        || source.records == 2
                            && self.available(MssqlAgentObject::Sessions)
                            && self.available(MssqlAgentObject::Services))
        })
    }
}

fn nonzero_i32(value: &str) -> bool {
    value.parse::<i32>().is_ok_and(|number| number != 0 && number.to_string() == value)
}
