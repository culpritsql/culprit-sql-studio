//! Interpret native replica direction and lag for the ordinary scan.
use super::samples::{AvailabilityReplicaSample, GeoReplicationSample};
use culprit_model::Counter;
use culprit_model::resources::{Replica, ReplicaCondition, ReplicaRole};

impl AvailabilityReplicaSample {
    pub fn scan_summary(&self) -> Option<Replica> {
        let (local, primary) = (self.is_local?, self.progress.is_primary?);
        if local && primary {
            return None;
        }
        let sync = match self.progress.mode {
            Some(0) => Some(culprit_model::t!("provider.mssql.replication.asynchronous_commit")),
            Some(1) => Some(culprit_model::t!("provider.mssql.replication.synchronous_commit")),
            _ => self.progress.native_mode.clone(),
        };
        Some(Replica {
            condition: if self.progress.state == Some(0) {
                ReplicaCondition::Stopped
            } else {
                ReplicaCondition::Reported
            },
            state: self.progress.native_state.clone(),
            sync,
            lag_seconds: number(self.progress.secondary_lag_seconds),
            lag_bytes: bytes(self.progress.redo_queue_kb),
            unsent_bytes: bytes(self.progress.log_send_queue_kb),
            ..Replica::new(
                self.native_name.as_deref().unwrap_or(&self.replica_id),
                if local { ReplicaRole::ThisServer } else { ReplicaRole::Replica },
            )
        })
    }

    pub fn direction_observed(&self) -> bool {
        self.is_local.is_some() && self.progress.is_primary.is_some()
    }

    pub fn is_local_secondary(&self) -> bool {
        self.is_local == Some(true) && self.progress.is_primary == Some(false)
    }
}

impl GeoReplicationSample {
    pub fn scan_summary(&self) -> Option<Replica> {
        let role = match self.role {
            Some(0) => ReplicaRole::Replica,
            Some(1) => ReplicaRole::ThisServer,
            _ => return None,
        };
        let name = match (&self.partner_server, &self.partner_database) {
            (Some(server), Some(database)) => format!("{server}/{database}"),
            _ => self.link_id.clone(),
        };
        Some(Replica {
            state: self.native_state.clone(),
            sync: Some(culprit_model::t!("provider.mssql.replication.asynchronous")),
            lag_seconds: number(self.lag_seconds),
            ..Replica::new(name, role)
        })
    }

    pub fn direction_observed(&self) -> bool {
        matches!(self.role, Some(0 | 1))
    }

    pub fn is_local_secondary(&self) -> bool {
        self.role == Some(1)
    }
}

fn number(value: Option<Counter>) -> Option<f64> {
    value.map(|value| value.get() as f64)
}
fn bytes(kibibytes: Option<Counter>) -> Option<f64> {
    kibibytes?.get().checked_mul(1024).map(|value| value as f64)
}

impl super::samples::OwnedSample {
    pub fn scan_summary(&self) -> Option<Replica> {
        match self {
            Self::Availability(row) => row.scan_summary(),
            Self::Geo(row) => row.scan_summary(),
            Self::Hyperscale(_) | Self::AzureLocal(_) => None,
        }
    }
    pub fn direction_observed(&self) -> bool {
        match self {
            Self::Availability(row) => row.direction_observed(),
            Self::Geo(row) => row.direction_observed(),
            Self::Hyperscale(_) | Self::AzureLocal(_) => false,
        }
    }
    pub fn is_local_secondary(&self) -> bool {
        match self {
            Self::Availability(row) => row.is_local_secondary(),
            Self::Geo(row) => row.is_local_secondary(),
            Self::Hyperscale(_) | Self::AzureLocal(_) => false,
        }
    }
}

/// Ordinary scans capture AG and geo-link observations on the collector's clock.
pub struct ReplicationRead {
    pub context: culprit_protocol::ObservationReadContext,
    pub sources: Vec<culprit_model::StateSourceCoverage>,
    pub observations: Vec<super::samples::ReplicationPoint>,
}

impl ReplicationRead {
    pub fn is_valid(&self) -> bool {
        self.context.is_valid()
            && culprit_protocol::replication_membership::admit(
                &self.sources,
                &self.observations,
                true,
                |source| {
                    (!source.complete_scope
                        || self.context.native().is_none_or(|context| context.partition.is_qualified()))
                        && super::samples::topology_coverage_valid(source, false)
                },
                |row| {
                    let sample = row.fact.as_sample();
                    // Topology has its own selected reader and cannot be attached to a scan without its native scope.
                    (sample.is_valid() && !sample.requires_topology() && sample.accepts_source(&row.source))
                        .then(|| (row.source.as_str(), sample.key()))
                },
            )
            .is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How a replica commits is our own phrase, so a shared copy has to show it in every language.
    #[test]
    fn a_shared_copy_shows_how_a_replica_commits_in_every_language() {
        let mut sample = GeoReplicationSample { role: Some(0), ..Default::default() };
        sample.native_state = Some("SEEDING".into());
        for language in culprit_model::i18n::languages() {
            culprit_model::i18n::scope(&language.code, || {
                let summary = sample.scan_summary().unwrap();
                let mut shared = summary.clone();
                culprit_model::redact::redact_replica_status(&mut shared, |_| None);
                assert_eq!((shared.state, shared.sync), (summary.state, summary.sync), "{}", language.code);
                for phrase in [
                    culprit_model::t!("provider.mssql.replication.asynchronous_commit"),
                    culprit_model::t!("provider.mssql.replication.synchronous_commit"),
                ] {
                    assert!(culprit_model::redact::is_state_word(&phrase), "{phrase}");
                }
            });
        }
    }
}
