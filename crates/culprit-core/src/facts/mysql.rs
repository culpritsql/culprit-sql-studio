//! MySQL and MariaDB native facts (`MysqlFact`).

use crate::facts::NativeSlot;
use crate::facts::required::RequiredAnswers;
use crate::facts::singleton::snapshot_field;
use crate::redact::SourceLabels;
use crate::telemetry::publication::PreparedNative;
use culprit_model::MeasurementScope;
use culprit_model::{DatabaseIdentity, GrammarProfile, SensitiveKind, StampLookup};
use culprit_mysql_knowledge::{
    group_replication::MYSQL_GROUP_REPLICATION_SOURCE,
    native_failures::error_log::{MysqlErrorLogObservation, MysqlErrorLogSnapshot},
    session_memory::SessionMemorySnapshot,
    source_question::MysqlQuestion,
};
use culprit_protocol::{DefinitionFields, ObservedSourceId, redact::FactShareDisposition};
use std::mem::discriminant;

use culprit_protocol::{ActivitySnapshotDescription, NativeReadContext};

use crate::facts::{
    EngineFact,
    recorded::{RecordedReads, recorded_reads},
};
use crate::telemetry::*;
use crate::{Observation, ObservationBody, SnapshotDraft as Snapshot, source_id};
use culprit_model::error::Result;
use culprit_mysql_knowledge::galera::ClusterHealth;

/// Bind the owner's native catalog to the host's record, receipt and selected request carriers.
pub type MysqlFact =
    culprit_mysql_knowledge::facts::MysqlFact<Observation, CapturedOperationalRead, ActivityBlockingFocusResult>;

impl From<MysqlFact> for EngineFact {
    fn from(fact: MysqlFact) -> Self {
        Self::Mysql(fact)
    }
}

impl EngineFact {
    pub(super) fn statement_event_work(
        &self,
    ) -> Option<&culprit_mysql_knowledge::request_work::MysqlCurrentRequestWorkObservation> {
        let Self::Mysql(fact) = self else { return None };
        fact.current_request_work()
    }
}

impl RequiredAnswers for MysqlFact {
    fn snapshot_slot(&self) -> Option<(NativeSlot, (&str, MeasurementScope))> {
        Some((NativeSlot::Mysql(discriminant(self)), self.singleton_envelope()?))
    }

    fn redact_sample(&mut self, _: &GrammarProfile) {
        self.redact_sample();
    }

    fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>) {
        self.record_definitions(fields);
    }

    fn prepare_publication(&self, _: &mut PreparedNative) -> Result<()> {
        Ok(())
    }

    fn withdraw_for_sharing(&mut self, _: &StampLookup<'_>) -> FactShareDisposition {
        self.snapshot_disposition()
    }

    fn redact_for_sharing(
        &mut self,
        grammar: &GrammarProfile,
        _: &DatabaseIdentity,
        _: &mut ObservedSourceId,
        labels: &mut SourceLabels<'_, '_>,
        lookup: &StampLookup<'_>,
    ) -> FactShareDisposition {
        match self {
            Self::GroupReplication(read) => {
                read.prepare_for_sharing(culprit_model::message!("view.group_replication.invalid"), grammar);
            }
            Self::Galera(read) => {
                read.prepare_for_sharing(culprit_model::message!("view.galera.invalid"), grammar);
            }
            _ => return self.redact_for_sharing(lookup, |raw| labels.name(raw)),
        }
        FactShareDisposition::Keep
    }

    fn visit_sensitive(&self, visit: &mut dyn FnMut(SensitiveKind, &str)) {
        self.visit_sensitive(visit);
    }
}

/// Operations that bind the MySQL catalog to the host's authenticated capture and report unions.
pub(super) trait MysqlRecords: Sized {
    fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion>;
    fn scope_activity_focus(&self) -> Option<&ActivityRequestFocus>;
    fn accepts_scoped_operational_row(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        row: &Observation,
    ) -> Result<Option<bool>>;
    fn native_schedule(&self) -> Option<(&dyn crate::analysis::jobs::NativeSchedule, bool)>;
}

impl MysqlRecords for MysqlFact {
    fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion> {
        match self {
            Self::MetadataLockContextScope(_) => Some(SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext)),
            _ => None,
        }
    }

    fn scope_activity_focus(&self) -> Option<&ActivityRequestFocus> {
        self.metadata_lock_context().map(|context| &context.request.focus)
    }

    fn accepts_scoped_operational_row(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        row: &Observation,
    ) -> Result<Option<bool>> {
        let fact = match &row.body {
            ObservationBody::Engine(EngineFact::Mysql(fact)) => Some(fact),
            _ => None,
        };
        Ok(self.accepts_scoped_sample(source, snapshot, fact))
    }

    fn native_schedule(&self) -> Option<(&dyn crate::analysis::jobs::NativeSchedule, bool)> {
        match self {
            Self::ScheduledEvents { snapshot, read_complete } => Some((snapshot.as_ref(), *read_complete)),
            _ => None,
        }
    }
}

snapshot_field!(Mysql, MysqlFact::ClusterHealth(ClusterHealth) => cluster_health,
    edit cluster_health_mut,
    set set_cluster_health(ClusterHealth)
);

pub const GROUP_REPLICATION: RecordedReads =
    recorded_reads!(Mysql, MysqlFact::GroupReplication, MYSQL_GROUP_REPLICATION_SOURCE, Server);

pub const GALERA: RecordedReads = recorded_reads!(Mysql, MysqlFact::Galera, source_id::CLUSTER_HEALTH, Server);

pub fn scheduled_events(snapshot: &Snapshot) -> Option<(&MysqlEventsSnapshot, bool)> {
    match snapshot.jobs_fact().ok()?? {
        EngineFact::Mysql(MysqlFact::ScheduledEvents { snapshot, read_complete }) => {
            Some((snapshot.as_ref(), *read_complete))
        }
        _ => None,
    }
}

snapshot_field!(Mysql, MysqlFact::ErrorLog(MysqlErrorLogSnapshot) => error_log,
    via EngineFact::is_native_failures_fact,
    set set_error_log(MysqlErrorLogSnapshot)
);

snapshot_field!(Mysql, MysqlFact::SessionMemorySnapshot(SessionMemorySnapshot) => session_memory,
    set set_session_memory(SessionMemorySnapshot)
);

pub fn metadata_lock_context_observation(
    snapshot: ActivitySnapshotDescription,
    focus_key: String,
    execution: impl Into<Box<NativeReadContext>>,
    result: impl Into<Box<MetadataLockContextDescription>>,
) -> SourceObservation {
    SourceObservation::activity_source_read(
        snapshot,
        focus_key,
        execution,
        MysqlFact::MetadataLockContextScope(result.into()),
    )
}

impl crate::facts::EngineFact {
    pub fn metadata_lock_context(&self) -> Option<&crate::telemetry::MetadataLockContextDescription> {
        let Self::Mysql(fact) = self else { return None };
        fact.metadata_lock_context()
    }
}

impl EngineFact {
    pub(super) fn mysql_failure_point(&self) -> Option<&MysqlErrorLogObservation> {
        let Self::Mysql(MysqlFact::MysqlErrorLog(row)) = self else { return None };
        Some(row.as_ref())
    }
}

impl From<MysqlErrorLogSnapshot> for EngineFact {
    fn from(snapshot: MysqlErrorLogSnapshot) -> Self {
        MysqlFact::ErrorLog(Box::new(snapshot)).into()
    }
}
