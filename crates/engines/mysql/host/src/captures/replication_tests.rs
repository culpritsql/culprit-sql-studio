//! A read of a group's member as Core stores it: what its row may be, and what the row shows by itself.

mod galera;
mod group_replication;

use super::bind_mysql_frozen;
use culprit_core::{
    Observation, ObservationBody,
    facts::EngineFact,
    telemetry::{
        CollectionDescription, CollectionRequest, CollectionSelection, DiagnosticOriginalCondition, ExportedRecord,
        NativeDataset, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord,
    },
};
use culprit_model::{CaptureIdentity, Counter, Roster, SourceContinuity, StateSourceCoverage};
use culprit_mysql_knowledge::{
    capture_dataset::MysqlCaptureDataset as MysqlDataset, facts::MysqlFact, replication_trends::ReplicationCaptureScope,
};
use culprit_portable_roster::engine_ids::{MYSQL, POSTGRES};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CollectionTarget, NativeReadContext, SourcePartition,
    replication_pressure::ReplicationSource,
};

/// What a capture recorded about itself, if its receipt fits.
pub(crate) fn recorded(source: &CollectionDescription) -> Option<(ReplicationCaptureScope<'_>, NativeReadContext)> {
    let SourceObservation::Snapshot { snapshot, header: None, scope: Some(EngineFact::Mysql(fact)) } =
        &source.observation
    else {
        return None;
    };
    fact.replication_capture(source, snapshot)
}

/// The whole server of an engine. No read of a member may name it.
fn database() -> CollectionTarget {
    culprit_model::identity::DatabaseIdentity::server(MYSQL, "db", "route.invalid", 3306, None).into()
}

fn request(source: &CollectionDescription) -> CollectionRequest {
    let CollectionTarget::Shared(resource) = &source.target else { panic!("a read of one server") };
    CollectionRequest {
        subject: CollectionSubject::Shared { resource: resource.clone() },
        selection: CollectionSelection::plain_snapshot(source.observation.snapshot().unwrap().dataset),
        budget: CollectionBudget::default(),
    }
}

/// The server that was read belongs to another engine, in the capture and in its receipt.
fn belongs_to_another_engine(source: &mut CollectionDescription) {
    let CollectionTarget::Shared(target) = &mut source.target else { panic!() };
    target.engine = POSTGRES;
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else { panic!() };
    member.engine = POSTGRES;
}

fn exported(
    source: &CollectionDescription,
    row: TelemetryRecord,
    roster: &Roster,
) -> culprit_model::Result<ExportedRecord> {
    let capture = CaptureIdentity { observation_id: "original".into(), revision: None };
    ExportedRecord::new_in(source, &capture, row, roster.require(&source.target.engine()).unwrap())
}

/// Neither the engine's own rule nor the export takes the row.
fn is_refused(source: &CollectionDescription, row: TelemetryRecord, change: &str) {
    let roster = culprit_portable_roster::builtin_subset(&[POSTGRES, MYSQL]).unwrap();
    let place = |error: &culprit_model::Error| error.diagnostic().unwrap().locator_in_test().map(str::to_owned);
    if source.target.engine() == POSTGRES {
        assert!(recorded(source).is_none());
        let native = row.validate_retained_native_row(source).expect_err(change);
        assert_eq!(place(&native).as_deref(), Some("telemetry.export.scoped_operational_row_matches"));
    }
    let error = exported(source, row, &roster).expect_err(change);
    if source.target.engine() == POSTGRES {
        assert_eq!(place(&error).as_deref(), Some("telemetry.export.owner_matches_capture"));
    }
}
