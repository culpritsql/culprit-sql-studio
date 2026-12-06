//! Interpret native replica direction and lag for the ordinary scan.
use super::samples::{AvailabilityReplicaSample, GeoReplicationSample};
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
            lag_seconds: number(&self.progress.secondary_lag_seconds),
            lag_bytes: bytes(&self.progress.redo_queue_kb),
            unsent_bytes: bytes(&self.progress.log_send_queue_kb),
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
            lag_seconds: number(&self.lag_seconds),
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

fn number(value: &Option<String>) -> Option<f64> {
    value.as_ref()?.parse::<u64>().ok().map(|value| value as f64)
}
fn bytes(value: &Option<String>) -> Option<f64> {
    value.as_ref()?.parse::<u64>().ok()?.checked_mul(1024).map(|value| value as f64)
}
