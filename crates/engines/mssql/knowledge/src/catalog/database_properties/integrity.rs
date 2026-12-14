//! A successful integrity check belongs to the writable primary. The target
//! database, standby visibility and collector delivery do not establish that role.
use super::{
    DatabasePropertiesRead, DatabasePropertyCodeKind, DatabasePropertyState, MssqlDatabaseReplicaRole,
    MssqlDatabaseReplicaRoleSource,
};
use crate::native_time::conservative_offset_free_age_days;
use crate::platform::Deployment;
use culprit_model::SharedResourceKind;

const MIN_NEVER_CHECKED_DB_AGE_DAYS: f64 = 14.0;

impl DatabasePropertiesRead {
    /// An Azure SQL Database or Hyperscale replica can also be local to a
    /// process. Only a qualified instance establishes SQL Server or Managed Instance.
    pub fn retained_integrity_check_days(&self) -> Option<f64> {
        self.context
            .native()?
            .partition
            .diagnostic_member(&self.target, |kind| kind == SharedResourceKind::Instance)
            .ok()?;
        self.integrity_check_days()
    }

    /// The live scan has the deployment probe from this connection.
    pub(crate) fn scan_integrity_check_days(&self, deployment: Deployment) -> Option<f64> {
        match deployment {
            Deployment::Boxed
            | Deployment::Express
            | Deployment::Linux
            | Deployment::Rds
            | Deployment::ManagedInstance => self.integrity_check_days(),
            Deployment::AzureSqlDatabase
            | Deployment::AzureHyperscale
            | Deployment::AzureSynapse
            | Deployment::Unknown => None,
        }
    }

    fn integrity_check_days(&self) -> Option<f64> {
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
        if point.has_recorded_checkdb()? {
            return conservative_offset_free_age_days(
                point.last_good_checkdb_without_offset.as_deref()?,
                &point.observed_at,
            );
        }
        let age =
            conservative_offset_free_age_days(point.catalog_created_without_offset.as_deref()?, &point.observed_at)?;
        (age > MIN_NEVER_CHECKED_DB_AGE_DAYS).then_some(age)
    }
}
