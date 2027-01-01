//! Synthetic diagnostic captures preserve private target authority only in recovery, not warehouse Details.
use super::{
    ActivityObservation, CollectionDescription, DIAGNOSTIC_CONTROLLER_VERSION, DIAGNOSTICS_SOURCE,
    DiagnosticCaptureDescription, DiagnosticCheckpointPart, DiagnosticEpisode, DiagnosticRevision, DiagnosticSignal,
    ExportedRecord, SourceObservation, TelemetryRecord,
};
use crate::capture_fixtures::{
    activity::{activity_evidence_cases, activity_observation},
    fixture,
};
use culprit_model::{
    ActivityScopeBasis,
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    time::SourceContinuity,
};
use culprit_model::{DatabaseIdentity, MeasurementScope};
use culprit_protocol::{
    ActivityCondition, ActivityPopulation, CollectionTarget, DiagnosticEvidenceRef, SourcePartition, TelemetryStream,
    collector_fleet::ActivityPolicy,
};
#[cfg(test)]
mod tests;

pub fn diagnostic_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    let mut server = DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MSSQL,
        "private-diagnostic-database",
        "private-diagnostic-host.internal",
        54339,
        Some("private-diagnostic-instance".into()),
    );
    server.incarnation = Some("private-diagnostic-incarnation".into());
    let target = CollectionTarget::Database(server.clone());
    let mut cases = [
        server.into(),
        DatabaseIdentity::file(
            culprit_portable_roster::engine_ids::SQLITE,
            "private-diagnostic-file",
            "/private/diagnostics/fixture.sqlite".into(),
        )
        .into(),
        CollectionTarget::Shared(SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("private-diagnostic-namespace"),
            native: NativeIdentity::new("private-diagnostic-native-id")
                .qualified("host", "private-diagnostic-native-host"),
        }),
    ]
    .into_iter()
    .map(diagnostic_evidence)
    .collect::<Vec<_>>();
    let local = |epoch: &str| SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            kind: SharedResourceKind::Node,
            namespace: NativeIdentity::new("private-diagnostic-compute-namespace"),
            native: NativeIdentity::new("private-diagnostic-member"),
        }),
        epoch: Some(epoch.into()),
    };
    let (mut older, mut records) = diagnostic_evidence_partition(target.clone(), local("private-older-epoch"), true);
    let (newer, new_records) = diagnostic_evidence_partition(target, local("private-newer-epoch"), false);
    let SourceObservation::Diagnostics(old) = &mut older.observation else { unreachable!() };
    let SourceObservation::Diagnostics(new) = newer.observation else { unreachable!() };
    old.scope_bindings.extend(new.scope_bindings);
    old.records += new.records;
    for record in new_records {
        match record {
            TelemetryRecord::Operational(_) => records.push(record),
            TelemetryRecord::DiagnosticCheckpoint(part) => {
                let Some(TelemetryRecord::DiagnosticCheckpoint(existing)) =
                    records.iter_mut().find(|row| matches!(row, TelemetryRecord::DiagnosticCheckpoint(_)))
                else {
                    unreachable!()
                };
                existing.episodes.extend(part.episodes);
                existing.id = existing.expected_id().unwrap();
                assert!(existing.is_valid());
            }
            _ => unreachable!(),
        }
    }
    cases.push((older, records));
    cases
}

pub fn diagnostic_evidence(target: CollectionTarget) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let partition = match &target {
        CollectionTarget::Shared(instance) => SourcePartition::InstanceLocal {
            member: Some(instance.clone()),
            epoch: Some("private-diagnostic-instance-process".into()),
        },
        _ => SourcePartition::Target,
    };
    diagnostic_evidence_partition(target, partition, false)
}

fn diagnostic_evidence_partition(
    target: CollectionTarget,
    partition: SourcePartition,
    is_only_writer: bool,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_roster();
    let (mut baseline, observation) = activity_original(target, partition);
    let SourceObservation::Activity { snapshot, .. } = &mut baseline.observation else { unreachable!() };
    snapshot.coverage.only_writer = is_only_writer;
    let observed_at = baseline.observation.activity().unwrap().at.clone();
    let mut native_capture = fixture().0.capture;
    if matches!(&baseline.partition, SourcePartition::InstanceLocal { .. }) {
        native_capture.observation_id = baseline.captured_range().unwrap().scope_id;
    }
    let original = ExportedRecord::new_in(
        &baseline,
        &native_capture,
        TelemetryRecord::from(observation.clone()),
        roster.require(&baseline.target.engine()).unwrap(),
    )
    .unwrap();
    let reference =
        DiagnosticEvidenceRef::from_export(&baseline, &digest(b"original-private-manifest"), &original, 0).unwrap();
    let parent = reference.capture_ref();
    let episode = DiagnosticEpisode::start(
        baseline.diagnostic_scope().unwrap(),
        DiagnosticSignal::Activity {
            key: observation.key,
            condition: ActivityCondition::LongRunning,
            policy: ActivityPolicy::default(),
        },
        culprit_model::UtcInstant::try_from(observed_at).unwrap(),
        reference,
    )
    .unwrap();
    let analyzed_at = "2020-01-01T12:00:01.000000000Z";
    let revision = DiagnosticRevision::between(None, episode, analyzed_at).unwrap().unwrap();
    let mut checkpoint = DiagnosticCheckpointPart {
        id: String::new(),
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: baseline.target.clone(),
        input: parent.clone(),
        part: 0,
        parts: 1,
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![revision.episode.clone()],
    };
    checkpoint.id = checkpoint.expected_id().unwrap();
    assert!(checkpoint.is_valid());
    let scope_bindings = [(revision.episode.scope.binding_key().unwrap(), revision.episode.scope.apart().0)].into();
    let row = TelemetryRecord::Operational(culprit_core::Observation::sample(
        DIAGNOSTICS_SOURCE,
        revision.id.clone(),
        culprit_core::ObservationBody::DiagnosticRevision(Box::new(revision)),
    ));
    assert!(row.is_valid());
    let source = CollectionDescription {
        partition: culprit_protocol::SourcePartition::Target,
        target: baseline.target,
        source: DIAGNOSTICS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Diagnostics(DiagnosticCaptureDescription {
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            parent,
            step_id: digest(b"private-diagnostic-step"),
            analyzed_at: culprit_model::UtcInstant::parse(analyzed_at).unwrap(),
            records: 1,
            checkpoint_records: 1,
            scope_bindings,
            refusals: Default::default(),
        }),
    };
    (source, vec![row, TelemetryRecord::DiagnosticCheckpoint(checkpoint)])
}

pub fn activity_original(
    target: CollectionTarget,
    partition: SourcePartition,
) -> (CollectionDescription, ActivityObservation) {
    let (mut baseline, _) = activity_evidence_cases().remove(0);
    baseline.target = target;
    baseline.partition = partition;
    let SourceObservation::Activity { snapshot: frame, .. } = &mut baseline.observation else { unreachable!() };
    frame.observations = 1;
    frame.native_rows = 1;
    if matches!(&baseline.partition, SourcePartition::InstanceLocal { .. }) {
        frame.epoch = baseline.partition.native_epoch().map(str::to_owned);
    }
    frame.scope =
        if baseline.target.database().is_some() { MeasurementScope::Database } else { MeasurementScope::Server };
    frame.coverage =
        StateSourceCoverage::observed(baseline.source.clone(), 1, frame.scope == MeasurementScope::Database);
    let mut observation =
        activity_observation(DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
    observation.database = baseline.target.database().map(|database| database.database.clone());
    if matches!(&baseline.target, CollectionTarget::Shared(instance) if instance.kind == SharedResourceKind::Instance) {
        frame.population = ActivityPopulation::UserSessionsCurrentRequestsAndBlockers;
        frame.database_writable = None;
        observation.scope = ActivityScopeBasis::InstanceMember;
    }
    (baseline, observation)
}

pub fn assert_diagnostic_capture(
    capture: &culprit_core::evidence::EvidenceCapture,
    source: &CollectionDescription,
    records: &[TelemetryRecord],
) {
    let roster = culprit_portable_roster::builtin_roster();
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    assert_eq!(capture.source(), source);
    let expected = records
        .iter()
        .filter(|row| row.stream() == TelemetryStream::OperationalSamples)
        .map(|row| {
            ExportedRecord::new_in(
                source,
                capture.capture(),
                row.clone(),
                roster.require(&source.target.engine()).unwrap(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(capture.records().len(), expected.len());
    for row in expected {
        assert!(
            capture.records().iter().any(|record| record.row() == &row),
            "restore the exact private target and original native receipt"
        );
    }
}
