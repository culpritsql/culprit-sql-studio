//! What is read about a window apart from its query history: looks at the running statements, and catalogs.
use super::{
    blocking::{BlockingCase, blocking_evidence},
    settings_findings::{SettingsFindingCase, settings_finding_evidence},
};
use culprit_core::telemetry::*;
use culprit_model::{MeasurementScope, coverage::StateSourceCoverage};
use culprit_protocol::{ActivityPopulation, ActivitySnapshotDescription, CollectionTarget, SourcePartition};

/// What one look at the running statements saw.
pub fn look(
    database: CollectionTarget,
    name: &str,
    at: &str,
    saw_something: bool,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (template, mut rows) = blocking_evidence(BlockingCase::Matched);
    if !saw_something {
        rows.clear();
    }
    let seen = rows.len() as u32;
    let observation = SourceObservation::plain_activity(ActivitySnapshotDescription {
        epoch: Some("statements".into()),
        database_writable: Some(true),
        observed_from: at.into(),
        observed_until: at.into(),
        at: at.into(),
        scope: MeasurementScope::Database,
        population: ActivityPopulation::ClientBackends,
        native_rows: seen,
        counted: Default::default(),
        observations: seen,
        coverage: StateSourceCoverage::collected(template.source.clone(), seen),
    });
    let source = CollectionDescription {
        target: database,
        partition: SourcePartition::Target,
        source: name.into(),
        observation,
        ..template
    };
    (source, rows)
}

/// The settings of this database, as they were read between these two times.
pub fn settings(database: CollectionTarget, read: [&str; 2]) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, rows) = settings_finding_evidence(SettingsFindingCase::Disabled);
    source.target = database.clone();
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }),
        ..
    } = &mut source.observation
    else {
        unreachable!("the settings come with the connection that read them")
    };
    execution.target = database;
    [execution.observed_from, execution.observed_until] = read.map(String::from);
    [snapshot.observed_from, snapshot.observed_until] = read.map(String::from);
    (source, rows)
}

/// The tables of a database that has none.
pub fn no_tables(
    database: CollectionTarget,
    [from, until]: [&str; 2],
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (template, _) = settings_finding_evidence(SettingsFindingCase::Empty);
    let observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Tables,
        observed_from: from.into(),
        observed_until: until.into(),
        records: 0,
        sources: vec![StateSourceCoverage::collected(culprit_model::coverage::sources::TABLES.into(), 0)],
    });
    let source = CollectionDescription { target: database, source: "tables-state".into(), observation, ..template };
    (source, Vec::new())
}
