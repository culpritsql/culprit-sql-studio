//! A successful integrity check belongs to the writable primary. The target
//! database, standby visibility and collector delivery do not establish that role.
use super::{
    DatabasePropertiesRead, DatabasePropertyCodeKind, DatabasePropertyState, MssqlDatabaseReplicaRole,
    MssqlDatabaseReplicaRoleSource,
};
use crate::native_time::conservative_offset_free_age_days;
use crate::platform::Deployment;
use culprit_model::SharedResourceKind;

/// What the server's own record says about integrity checks.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum IntegrityCheck {
    Recorded {
        days: f64,
    },
    /// The server has no successful check on record. It doesn't record a check of a restored copy or of another
    /// replica here, so this is not the age of a check.
    NotRecorded {
        database_days: f64,
    },
}

impl IntegrityCheck {
    pub fn record(self, posture: &mut culprit_model::PostureSnapshot) {
        match self {
            Self::Recorded { days } => posture.last_integrity_check_days = Some(days),
            Self::NotRecorded { database_days } => posture.days_without_integrity_check = Some(database_days),
        }
    }
}

impl DatabasePropertiesRead {
    /// An Azure SQL Database or Hyperscale replica can also be local to a
    /// process. Only a qualified instance establishes SQL Server or Managed Instance.
    pub fn retained_integrity_check(&self) -> Option<IntegrityCheck> {
        self.context
            .native()?
            .partition
            .diagnostic_member(&self.target, |kind| kind == SharedResourceKind::Instance)
            .ok()?;
        self.integrity_check()
    }

    /// The live scan has the deployment probe from this connection.
    pub(crate) fn scan_integrity_check(&self, deployment: Deployment) -> Option<IntegrityCheck> {
        match deployment {
            Deployment::Boxed
            | Deployment::Express
            | Deployment::Linux
            | Deployment::Rds
            | Deployment::ManagedInstance => self.integrity_check(),
            Deployment::AzureSqlDatabase
            | Deployment::AzureHyperscale
            | Deployment::AzureSynapse
            | Deployment::Unknown => None,
        }
    }

    fn integrity_check(&self) -> Option<IntegrityCheck> {
        if !self.read_complete || !self.source.complete_scope || !self.is_valid() {
            return None;
        }
        let point = self.observation.as_deref()?;
        if point.writable() != Some(true)
            || point.catalog_read_only != Some(false)
            || point.in_standby != Some(false)
            || point.state(DatabasePropertyCodeKind::CatalogState) != Some(DatabasePropertyState::Online)
            || !matches!(
                point.local_replica_role,
                Some(
                    MssqlDatabaseReplicaRole::NotInAvailabilityGroup { .. }
                        | MssqlDatabaseReplicaRole::LocalAvailabilityGroup {
                            source: MssqlDatabaseReplicaRoleSource::HadrDatabaseReplicaStates,
                            is_primary: Some(true),
                            ..
                        }
                )
            )
        {
            return None;
        }
        let age = |time: &str| conservative_offset_free_age_days(time, &point.observed_at);
        Some(if point.has_recorded_checkdb()? {
            IntegrityCheck::Recorded { days: age(point.last_good_checkdb_without_offset.as_deref()?)? }
        } else {
            IntegrityCheck::NotRecorded { database_days: age(point.catalog_created_without_offset.as_deref()?)? }
        })
    }
}
