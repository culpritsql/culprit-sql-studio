//! Interpret native replica direction and lag for the ordinary scan.
use super::samples::{
    AvailabilityReplicaSample, GeoReplicationSample, MssqlAzureReplicaState, MssqlReplicaDatabaseProgress,
};
use culprit_model::Counter;
use culprit_model::resources::{Replica, ReplicaCondition, ReplicaRole};

impl AvailabilityReplicaSample {
    pub fn scan_summary(&self) -> Option<Replica> {
        let (local, primary) = (self.is_local?, self.progress.is_primary?);
        if local && primary {
            return None;
        }
        let role = if local { ReplicaRole::ThisServer } else { ReplicaRole::Replica };
        Some(self.progress.summary(self.native_name.as_deref().unwrap_or(&self.replica_id), role))
    }

    pub fn direction_observed(&self) -> bool {
        self.is_local.is_some() && self.progress.is_primary.is_some()
    }

    /// Whether the catalog showed the group and the replica, and not only their state.
    pub fn names_observed(&self) -> bool {
        self.group.as_ref().is_some_and(|group| group.catalog_observed)
            && self.replica.as_ref().is_some_and(|replica| replica.catalog_observed)
    }

    pub fn is_local_secondary(&self) -> bool {
        self.is_local == Some(true) && self.progress.is_primary == Some(false)
    }
}

impl MssqlAzureReplicaState {
    /// Azure SQL Database shows a database only its own replica. The primary has nobody to be late against.
    pub fn scan_summary(&self) -> Option<Replica> {
        self.is_local_secondary().then(|| self.progress.summary(&self.replica_id, ReplicaRole::ThisServer))
    }

    pub fn is_local_secondary(&self) -> bool {
        self.is_local && self.progress.is_primary == Some(false)
    }
}

impl MssqlReplicaDatabaseProgress {
    fn summary(&self, name: &str, role: ReplicaRole) -> Replica {
        let sync = match self.mode {
            Some(0) => Some(culprit_model::t!("provider.mssql.replication.asynchronous_commit")),
            Some(1) => Some(culprit_model::t!("provider.mssql.replication.synchronous_commit")),
            _ => self.native_mode.clone(),
        };
        Replica {
            condition: if self.state == Some(0) { ReplicaCondition::Stopped } else { ReplicaCondition::Reported },
            state: self.native_state.clone(),
            sync,
            lag_seconds: number(self.secondary_lag_seconds),
            lag_bytes: bytes(self.redo_queue_kb),
            unsent_bytes: bytes(self.log_send_queue_kb),
            ..Replica::new(name, role)
        }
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
            Self::AzureLocal(row) => row.scan_summary(),
            Self::Hyperscale(_) => None,
        }
    }
    /// Only an availability group has names in a catalog that a login may not see.
    pub fn names_observed(&self) -> bool {
        match self {
            Self::Availability(row) => row.names_observed(),
            Self::Geo(_) | Self::Hyperscale(_) | Self::AzureLocal(_) => true,
        }
    }
    pub fn direction_observed(&self) -> bool {
        match self {
            Self::Availability(row) => row.direction_observed(),
            Self::Geo(row) => row.direction_observed(),
            Self::AzureLocal(row) => row.progress.is_primary.is_some(),
            Self::Hyperscale(_) => false,
        }
    }
    pub fn is_local_secondary(&self) -> bool {
        match self {
            Self::Availability(row) => row.is_local_secondary(),
            Self::Geo(row) => row.is_local_secondary(),
            Self::AzureLocal(row) => row.is_local_secondary(),
            Self::Hyperscale(_) => false,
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

    #[test]
    fn a_readable_copy_on_azure_says_how_late_it_is_and_the_primary_has_nothing_to_say() {
        let state = |is_primary| MssqlAzureReplicaState {
            database_id: 5,
            replica_id: "11111111-2222-3333-4444-555555555555".into(),
            is_local: true,
            database_writable: is_primary == Some(true),
            observed_at: "2020-01-01T00:00:00.000000000Z".into(),
            group_id: None,
            group_database_id: None,
            progress: MssqlReplicaDatabaseProgress {
                is_primary,
                state: Some(1),
                secondary_lag_seconds: Some(Counter::new(120)),
                ..Default::default()
            },
        };
        let copy = state(Some(false)).scan_summary().unwrap();
        assert_eq!((copy.role, copy.lag_seconds), (ReplicaRole::ThisServer, Some(120.0)));
        assert_eq!(copy.condition, ReplicaCondition::Reported);
        assert!(state(Some(true)).scan_summary().is_none());
        assert!(state(None).scan_summary().is_none());
    }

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
