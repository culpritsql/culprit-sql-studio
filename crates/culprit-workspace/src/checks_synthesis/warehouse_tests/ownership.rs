//! The archive and the directly supplied proof path have identical ownership and receipt requirements.

use culprit_model::Counter;
use culprit_mysql_knowledge::session_context::MysqlSessionContext;
use culprit_postgres_knowledge::family::activity_point::BackendSample;

use super::{ChecksSynthesizer, EvidenceCapture, EvidenceFamily, Role, TakingPart, settings_source};
use crate::capture_fixtures::ReadOnlyFixture;
use culprit_core::telemetry::*;
use culprit_model::{EngineRefusal, Error, Roster};
use culprit_model::{
    NativeActivityIdentity,
    derived_diagnosis::{
        DerivedAttributionStatus, DerivedDisplayContext, DerivedInputRole, DerivedOutputCoverage, DerivedOutputGap,
    },
    error_detail::DeliveryProblem,
    identity::SessionLifecycle,
    time::{SourceContinuity, canonical_time},
};
use culprit_protocol::{ActivityCondition, CollectionTarget, DiagnosticEvidenceRef, collector_fleet::ActivityPolicy};
use std::sync::Arc;

fn analyzer(roster: Roster) -> ChecksSynthesizer {
    ChecksSynthesizer::new_in(
        Arc::new(culprit_core::analysis::Pipeline::builtin()),
        "archive-redaction-parity",
        Arc::new(roster),
    )
    .unwrap()
}

fn replay_with_both_policies(
    primary: &EvidenceCapture,
    context: &[&EvidenceCapture],
) -> (DerivedDiagnosis, DerivedDiagnosis) {
    let display = DerivedDisplayContext { connection_alias: "Orders".into(), environment: None, database_name: None };
    let recorded_at = "2026-11-22T10:01:00Z";
    let full = analyzer(culprit_portable_roster::builtin_roster())
        .synthesize_captures(primary, context, recorded_at, &display)
        .unwrap();
    let proofs = std::iter::once(primary)
        .chain(context.iter().copied())
        .map(EvidenceCapture::verified_original)
        .collect::<culprit_model::Result<Vec<_>>>()
        .unwrap();
    let originals = proofs.iter().collect::<Vec<_>>();
    let roster = culprit_portable_roster::builtin_subset(&[primary.source().target.engine()]).unwrap();
    let scoped = analyzer(roster).analyze_originals(&originals, recorded_at, &display, vec![]).unwrap();
    assert_eq!(
        full.description.inputs.iter().map(|input| &input.capture).collect::<Vec<_>>(),
        originals.iter().map(|original| original.original()).collect::<Vec<_>>()
    );
    assert_eq!(full.description.inputs, scoped.description.inputs);
    assert_eq!(full.description.analysis_id, scoped.description.analysis_id);
    assert_eq!(full.description.output_coverage, scoped.description.output_coverage);
    for output in [&full, &scoped] {
        assert_eq!(Some(output.description.counts), output.counts());
    }
    (full, scoped)
}

#[tokio::test]
async fn scoped_incident_redaction_preserves_the_serialized_incident() {
    let (source, rows) = crate::capture_fixtures::diagnostics::diagnostic_evidence_cases().remove(0);
    let primary = ReadOnlyFixture::capture_selected(
        source,
        rows,
        501,
        "2020-01-01T12:15:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let (full, scoped) = replay_with_both_policies(&primary, &[]);
    assert_eq!(full.description.inputs[0].role, DerivedInputRole::Revision);
    assert_eq!(full.description.output_coverage.incidents, DerivedOutputCoverage::Evaluated);
    assert_eq!(
        full.description.output_coverage.findings,
        DerivedOutputCoverage::ContextUnavailable { reason: DerivedOutputGap::AnalysisSourceUnavailable }
    );
    assert!(full.findings.is_empty());
    assert_eq!(full.incidents.len(), 1);
    assert_eq!(serde_json::to_vec(&full.incidents).unwrap(), serde_json::to_vec(&scoped.incidents).unwrap());
}

#[tokio::test]
async fn scoped_job_redaction_preserves_the_serialized_change() {
    let (source, rows) = crate::capture_fixtures::job_executions::job_execution_evidence(
        crate::capture_fixtures::job_executions::JobExecutionCase::TimescaleFailed,
    );
    let primary = ReadOnlyFixture::capture_selected(
        source,
        rows,
        502,
        "2026-11-22T10:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let (full, scoped) = replay_with_both_policies(&primary, &[]);
    assert!(full.changes.iter().any(|change| change.change.job_execution.is_some()));
    assert!(full.changes.iter().all(|change| !change.reports_regression(&full.description)));
    assert_eq!(serde_json::to_vec(&full.changes).unwrap(), serde_json::to_vec(&scoped.changes).unwrap());
}

async fn rep_gauge_capture(minute: u8, queue: u64) -> EvidenceCapture {
    use culprit_core::facts::EngineFact;
    use culprit_mysql_knowledge::facts::MysqlFact;
    let (mut source, mut rows) =
        crate::capture_fixtures::galera::galera_evidence(crate::capture_fixtures::galera::GaleraCase::Queued);
    let from = format!("2020-01-01T00:{minute:02}:00Z");
    let until = format!("2020-01-01T00:{minute:02}:01Z");
    let SourceObservation::Snapshot {
        snapshot,
        scope: Some(EngineFact::Mysql(MysqlFact::GaleraScope { metadata })),
        ..
    } = &mut source.observation
    else {
        panic!("expected Galera snapshot")
    };
    metadata.observed_at.clone_from(&from);
    snapshot.observed_from.clone_from(&from);
    snapshot.observed_until.clone_from(&until);
    let [TelemetryRecord::Operational(row)] = rows.as_mut_slice() else { panic!("expected one point") };
    let culprit_core::ObservationBody::Engine(EngineFact::Mysql(MysqlFact::MariadbGalera(point))) = &mut row.body
    else {
        panic!("expected a Galera reading");
    };
    point.observed_from.clone_from(&from);
    point.observed_until = until;
    point.receive_queue = Some(Counter::new(queue));
    row.key = point.key().unwrap();
    ReadOnlyFixture::capture_selected(
        source,
        rows,
        510 + u64::from(minute),
        &from,
        &[EvidenceFamily::OperationalSamples],
    )
    .await
}

#[tokio::test]
async fn a_duplicate_original_is_refused_before_any_native_comparison() {
    let capture = rep_gauge_capture(1, 7).await;
    let original = capture.verified_original().unwrap();
    let display = DerivedDisplayContext { connection_alias: "Orders".into(), environment: None, database_name: None };
    let error = analyzer(culprit_portable_roster::builtin_roster())
        .analyze_originals(&[&original, &original], "2026-11-22T10:01:00Z", &display, vec![])
        .unwrap_err();
    assert_eq!(error.detail, DeliveryProblem::Integrity.error().detail);
}

#[tokio::test]
async fn scoped_replication_redaction_preserves_the_serialized_change() {
    let earlier = rep_gauge_capture(1, 7).await;
    let later = rep_gauge_capture(4, 107).await;
    let (full, scoped) = replay_with_both_policies(&later, &[&earlier]);
    // The older read is only what the newer one is compared with.
    let times = |from: &str, until: &str| [from, until].map(|at| canonical_time(at).unwrap());
    let description = &full.description;
    let observed = [&description.observed_from, &description.observed_until];
    assert_eq!(observed.map(Clone::clone), times("2020-01-01T00:04:00Z", "2020-01-01T00:04:01Z"));
    let read = [&description.judged_read_from, &description.judged_read_until];
    assert_eq!(read.map(Clone::clone), times(later.collected_from(), later.collected_until()));
    assert_eq!(full.description.output_coverage.changes, DerivedOutputCoverage::Evaluated);
    assert_eq!(
        full.description.output_coverage.incidents,
        DerivedOutputCoverage::ContextUnavailable { reason: DerivedOutputGap::NoDiagnosticRevisions }
    );
    assert!(full.incidents.is_empty());
    assert_eq!(full.description.counts.changes, 1);
    assert_eq!(full.changes.len(), 1);
    assert_eq!(full.changes[0].change.kind, culprit_model::events::EventKind::Replication);
    assert!(full.changes[0].reports_regression(&full.description));
    assert!(scoped.changes[0].reports_regression(&scoped.description));
    let mut reversed = full.changes[0].clone();
    reversed.inputs.reverse();
    assert!(!reversed.reports_regression(&full.description));
    let mut legacy = full.description.clone();
    legacy.change_evaluations.clear();
    assert!(!full.changes[0].reports_regression(&legacy));
    assert_eq!(serde_json::to_vec(&full.changes).unwrap(), serde_json::to_vec(&scoped.changes).unwrap());
}

#[tokio::test]
async fn falling_replication_pressure_does_not_publish_a_regression() {
    let earlier = rep_gauge_capture(1, 107).await;
    let later = rep_gauge_capture(4, 7).await;
    let (full, scoped) = replay_with_both_policies(&later, &[&earlier]);
    assert_eq!(full.description.output_coverage.changes, DerivedOutputCoverage::Evaluated);
    assert!(full.changes.is_empty());
    assert!(scoped.changes.is_empty());
}

async fn changed_setting(primary: &CollectionDescription, at: &str, value: &str, sequence: u64) -> EvidenceCapture {
    let (mut source, rows) = settings_source(primary, at, value);
    source.source = "native-settings".into();
    source.continuity = SourceContinuity::Unverified;
    ReadOnlyFixture::capture_selected(source, rows, sequence, at, &[EvidenceFamily::SettingObservations]).await
}

#[tokio::test]
async fn scoped_setting_redaction_preserves_the_serialized_change() {
    let fixture = crate::capture_fixtures::query_compilation_followup::query_compilation_followup_original();
    let original = fixture.source.clone();
    let primary = ReadOnlyFixture::capture_selected(
        fixture.source,
        fixture.records,
        520,
        "2020-01-01T12:01:00Z",
        &[
            EvidenceFamily::QueryDefinitions,
            EvidenceFamily::PlanDefinitions,
            EvidenceFamily::QueryRuntime,
            EvidenceFamily::QueryWaits,
        ],
    )
    .await;
    let before = changed_setting(&original, "2020-01-01T10:00:00Z", "0", 521).await;
    let after = changed_setting(&original, "2020-01-01T11:00:00Z", "8", 522).await;
    let (full, scoped) = replay_with_both_policies(&primary, &[&before, &after]);
    assert_eq!(full.description.inputs[0].role, DerivedInputRole::Observation);
    for input in &full.description.inputs[1..] {
        assert_eq!(input.role, DerivedInputRole::Catalog);
        assert!(input.catalog.as_ref().is_some_and(|catalog| catalog.native_time.is_some()));
    }
    assert_eq!(full.changes.len(), 1);
    assert_eq!(full.changes[0].change.object.as_deref(), Some("MAXDOP"));
    assert!(!full.changes[0].change.minor);
    assert!(!full.changes[0].reports_regression(&full.description));
    assert_eq!(serde_json::to_vec(&full.changes).unwrap(), serde_json::to_vec(&scoped.changes).unwrap());
}

/// The constructor now refuses the foreign scope. Also exercise the independent archive check with
/// a locally consistent claim that still points at the exact foreign capture, manifest, row and payload.
fn incident_claim(
    scope: &DiagnosticScope,
    actor: &ActivityObservation,
    mut reference: DiagnosticEvidenceRef,
    foreign_scope: bool,
) -> DiagnosticEpisode {
    let open = |reference| {
        DiagnosticEpisode::start(
            scope.clone(),
            DiagnosticSignal::Activity {
                key: actor.key.clone(),
                condition: ActivityCondition::LongRunning,
                policy: ActivityPolicy::default(),
            },
            culprit_model::UtcInstant::parse("2020-01-01T12:00:02Z").unwrap(),
            reference,
        )
    };
    if foreign_scope {
        assert!(open(reference.clone()).is_err());
        let claimed = scope.receipt_scope_id().unwrap();
        assert_ne!(reference.source_scope_id, claimed);
        reference.source_scope_id = claimed;
    }
    open(reference).unwrap()
}

/// The incident stays and says that a part of its evidence is refused. What the foreign row recorded reaches neither the
/// incident nor a finding.
#[track_caller]
/// The poll that opened the incident is left out, and the incident says why.
fn assert_left_out(diagnosis: &DerivedDiagnosis, foreign: &ActivityObservation, why: &Error) {
    diagnosis.validate().unwrap();
    let [incident] = diagnosis.incidents.as_slice() else { panic!("one incident") };
    let says = culprit_checks::case::CasePart::Opening.missing(why);
    assert!(incident.entry.reasons.iter().any(|reason| reason.source() == Some(&says)), "{:?}", incident.entry.reasons);
    assert_eq!(incident.case.status, DerivedAttributionStatus::Unestablished);
    assert!(incident.case.participants.is_empty() && incident.case.claims.is_empty(), "{:?}", incident.case);
    assert!(diagnosis.findings.is_empty(), "{:?}", diagnosis.findings);
    let sql = foreign.statement.whole_text().expect("the foreign row has a statement");
    assert!(!serde_json::to_string(diagnosis).unwrap().contains(sql), "the foreign statement was published");
}

#[tokio::test]
async fn an_exact_foreign_activity_receipt_cannot_contribute_to_an_incident() {
    let (source, rows) =
        crate::capture_fixtures::blocking::blocking_evidence(crate::capture_fixtures::blocking::BlockingCase::Matched);
    assert_eq!(source.target.engine(), culprit_portable_roster::engine_ids::POSTGRES);
    let activity = ReadOnlyFixture::capture_selected(
        source,
        rows,
        580,
        "2020-01-01T12:00:01Z",
        &[EvidenceFamily::ActivityObservations],
    )
    .await;
    let original = activity.verified_original().unwrap();
    let TelemetryRecord::Activity(actor) = &original.records()[0].row().record else { panic!() };
    let reference = original.reference(0).unwrap();

    let (mut source, mut rows) = crate::capture_fixtures::diagnostics::diagnostic_evidence_cases().remove(0);
    assert_eq!(source.target.engine(), culprit_portable_roster::engine_ids::MSSQL);
    let TelemetryRecord::Operational(observation) = &mut rows[0] else { panic!() };
    let culprit_core::ObservationBody::DiagnosticRevision(saved) = &mut observation.body else { panic!() };
    let episode = incident_claim(&saved.episode.scope, actor, reference, true);
    let parent = episode.first.capture_ref();
    let at = "2020-01-01T12:00:03Z";
    **saved = DiagnosticRevision::between(None, episode, at).unwrap().unwrap();
    let current = saved.episode.clone();
    observation.key.clone_from(&saved.id);
    let TelemetryRecord::DiagnosticCheckpoint(checkpoint) = &mut rows[1] else { panic!() };
    checkpoint.episodes = vec![current];
    checkpoint.input = parent.clone();
    checkpoint.id = checkpoint.expected_id().unwrap();
    let SourceObservation::Diagnostics(header) = &mut source.observation else { panic!() };
    header.parent = parent;
    header.analyzed_at = culprit_model::UtcInstant::parse(at).unwrap();

    let primary = ReadOnlyFixture::capture_selected(source, rows, 581, at, &[EvidenceFamily::OperationalSamples]).await;
    let display = DerivedDisplayContext { connection_alias: "Orders".into(), environment: None, database_name: None };
    // Without the owner of a row, nobody can say what the row means. That costs its capture, and not the incident.
    let only_the_incidents = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]);
    let programs = [
        (culprit_portable_roster::builtin_roster(), DeliveryProblem::Integrity.error()),
        (only_the_incidents.unwrap(), EngineRefusal::unknown("postgres").into()),
    ];
    for (roster, why) in programs {
        let reply = analyzer(roster).synthesize_captures(&primary, &[&activity], at, &display);
        assert_left_out(&reply.unwrap(), actor, &why);
    }
}

#[tokio::test]
async fn incident_contributors_must_share_the_scope_and_the_rows_typed_owner() {
    let (mut source, rows) =
        crate::capture_fixtures::blocking::blocking_evidence(crate::capture_fixtures::blocking::BlockingCase::Matched);
    // A scheduled Activity read has no focused request binding. A focused export would reject
    // the changed actor before the archive reader had an independently authenticated row to check.
    source.observation = SourceObservation::plain_activity(source.observation.activity().unwrap().clone());
    let mut scope = source.diagnostic_scope().unwrap();
    for (foreign_database, foreign_native) in [(true, false), (false, true), (false, false)] {
        let mut rows = rows.clone();
        for record in &mut rows {
            let TelemetryRecord::Activity(actor) = record else { panic!("activity") };
            let native = if foreign_native {
                actor.key.session.generation = "1".into();
                actor.key.request = Some(NativeActivityIdentity { id: "2".into(), generation: "3".into() });
                SessionNativeContext::Mysql(MysqlSessionContext {
                    default_database: Some("orders".into()),
                    request_schema: None,
                    thread_type: None,
                    thread_name: None,
                    last_statement_ms: None,
                    unseen_owners: Default::default(),
                    unnamed_waiters: None,
                })
            } else {
                SessionNativeContext::Postgres(BackendSample {
                    database_oid: Some("42".into()),
                    database_name: Some("db".into()),
                    backend_type: Some("client backend".into()),
                    ..Default::default()
                })
            };
            actor.session_context = Some(Box::new(ActivitySessionContext {
                lifecycle: SessionLifecycle::Running,
                login_age_ms: None,
                last_request_end_age_ms: None,
                client_library: None,
                client_process_id: None,
                native: Some(Box::new(native)),
            }));
            assert!(actor.is_valid());
        }
        let at = "2020-01-01T12:00:01Z";
        let families = &[EvidenceFamily::ActivityObservations];
        let activity = if foreign_native {
            ReadOnlyFixture::capture_selected_for_foreign_owner_refusal(source.clone(), rows, 583, at, families).await
        } else {
            ReadOnlyFixture::capture_selected(source.clone(), rows, 583, at, families).await
        };
        let original = activity.verified_original().unwrap();
        let exported = original.records()[0].row();
        let TelemetryRecord::Activity(actor) = &exported.record else { panic!("activity") };
        let reference = if foreign_native {
            assert!(original.reference(0).is_err());
            DiagnosticEvidenceRef {
                origin: Default::default(),
                capture: exported.capture.clone(),
                manifest_sha256: original.capture_manifest_sha256().into(),
                source_scope_id: original.source().captured_range().unwrap().scope_id.clone(),
                stream: exported.record.stream(),
                native_key: exported.record.native_identity(),
                batch_id: exported.batch_id.clone(),
                record_id: exported.record_id.clone().unwrap(),
                payload_sha256: exported.payload_sha256().unwrap().into(),
                representation_version: exported.representation_version,
                row_ordinal: 0,
            }
        } else {
            original.reference(0).unwrap()
        };
        scope.target = source.target.clone();
        if foreign_database {
            let CollectionTarget::Database(target) = &mut scope.target else { panic!("database") };
            target.database = "warehouse".into();
        }

        let (mut diagnosis, mut records) = crate::capture_fixtures::diagnostics::diagnostic_evidence_cases().remove(0);
        diagnosis.target = scope.target.clone();
        let at = "2020-01-01T12:00:03Z";
        let episode = incident_claim(&scope, actor, reference, foreign_database);
        let parent = episode.first.capture_ref();
        let revision = DiagnosticRevision::between(None, episode, at).unwrap().unwrap();
        let [TelemetryRecord::Operational(record), TelemetryRecord::DiagnosticCheckpoint(checkpoint)] =
            records.as_mut_slice()
        else {
            panic!("diagnostic records")
        };
        checkpoint.target = diagnosis.target.clone();
        checkpoint.episodes = vec![revision.episode.clone()];
        checkpoint.input = parent.clone();
        checkpoint.id = checkpoint.expected_id().unwrap();
        record.key.clone_from(&revision.id);
        record.body = culprit_core::ObservationBody::DiagnosticRevision(Box::new(revision));
        let SourceObservation::Diagnostics(header) = &mut diagnosis.observation else { panic!("diagnostics") };
        header.parent = parent;
        header.analyzed_at = culprit_model::UtcInstant::parse(at).unwrap();
        header.scope_bindings = [(scope.key().unwrap(), scope.clone())].into();
        let primary =
            ReadOnlyFixture::capture_selected(diagnosis, records, 584, at, &[EvidenceFamily::OperationalSamples]).await;
        let display =
            DerivedDisplayContext { connection_alias: "Orders".into(), environment: None, database_name: None };
        let without_mysql = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]);
        let nobody_knows_its_rows =
            if foreign_native { EngineRefusal::unknown("mysql").into() } else { DeliveryProblem::Integrity.error() };
        let programs = [
            (culprit_portable_roster::builtin_roster(), DeliveryProblem::Integrity.error()),
            (without_mysql.unwrap(), nobody_knows_its_rows),
        ];
        for (roster, why) in programs {
            let result = analyzer(roster).synthesize_captures(&primary, &[&activity], at, &display).unwrap();
            if foreign_database || foreign_native {
                assert_left_out(&result, actor, &why);
            } else {
                assert!(result.incidents[0].only(Role::Affected).actor.is_some());
            }
        }
    }
}
