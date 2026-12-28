use super::*;
use crate::capture_fixtures::commit_pipeline::{CommitPipelineCase as Case, commit_pipeline_fixture};
use crate::capture_fixtures::mssql_test_ext::StorageRead;
use culprit_core::evidence::{EvidenceCapture, NativeProjection};
use culprit_core::{CommitPipelineFact, CommitPipelineReport};
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::plan::digest;
use culprit_model::time::ResetMarker;
use culprit_model::{
    MeasurementScope,
    coverage::{SourceState, StateSourceCoverage},
    derived_diagnosis::DerivedAttributionStatus,
    key, t,
    time::ObservationBounds,
};
use culprit_mssql::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE;
use culprit_mssql::resources::space::read::StoragePoint;
use culprit_protocol::reports::commit_pipeline::{
    CommitPipelineContextBinding, CommitPipelineCounterKind, CommitPipelineIncrease, CommitPipelineStage,
};
use culprit_protocol::{
    ActivityCondition, ActivityWaitClass, CollectionTarget, DiagnosticLifecycle, LocalResourceReadScope,
    collector_fleet::ActivityPolicy, derived_diagnosis::participants::DerivedParticipantStatement,
};

/// It ran nothing any more when somebody looked, so its statement is only the last one.
fn ran_before(producer: &DerivedParticipant) -> bool {
    !producer.statements.is_empty()
        && producer.statements.iter().all(|known| matches!(known, DerivedParticipantStatement::Previous { .. }))
}

async fn captures(case: Case, sequence: u64) -> Vec<EvidenceCapture> {
    let mut captures = Vec::new();
    for (index, original) in commit_pipeline_fixture(case).originals.into_iter().enumerate() {
        captures.push(Box::pin(retained(original.source, original.records, sequence + index as u64)).await);
    }
    captures
}
fn explain(captures: &[EvidenceCapture]) -> CommitPipelineReport {
    let originals = captures.iter().map(|capture| capture.verified_original().unwrap()).collect::<Vec<_>>();
    let borrowed = originals.iter().collect::<Vec<_>>();
    let owner = crate::fixture_admission::fixture_engine(originals[0].source().target.engine());
    culprit_core::analysis::commit_pipeline::explain_in(
        &borrowed,
        &originals[0].reference(0).unwrap(),
        culprit_model::engine_access::EngineAccess::admitted(owner),
    )
    .unwrap()
}
fn observe(capture: &EvidenceCapture, previous: Option<&DiagnosticCheckpoint>) -> DiagnosticObservationUpdate {
    let original = capture.verified_original().unwrap();
    let references =
        (0..original.records().len()).map(|position| original.reference(position).unwrap()).collect::<Vec<_>>();
    let rows = original
        .records()
        .iter()
        .zip(&references)
        .map(|(row, reference)| {
            let TelemetryRecord::Activity(observation) = &row.row().record else { panic!() };
            DiagnosticActivityRow { reference, observation }
        })
        .collect::<Vec<_>>();
    let earlier = a_second_earlier(original.source(), original.original());
    observe_diagnostic_activity(
        original.source(),
        original.original(),
        &rows,
        previous.or(Some(&earlier)),
        &ActivityPolicy::default(),
        "2020-01-01T12:00:10Z",
    )
    .unwrap()
}
fn log_episode(update: &DiagnosticObservationUpdate) -> DiagnosticEpisode {
    update
        .checkpoint
        .episodes
        .iter()
        .find(|episode| {
            matches!(episode.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. })
        })
        .unwrap()
        .clone()
}
fn transaction_count(report: &CommitPipelineReport) -> usize {
    report
        .increases
        .iter()
        .filter(|increase| matches!(increase, CommitPipelineIncrease::TransactionLogBytes { .. }))
        .count()
}
fn allocation_count(report: &CommitPipelineReport) -> usize {
    report
        .increases
        .iter()
        .filter(|increase| matches!(increase, CommitPipelineIncrease::CatalogLogAllocationBytes { .. }))
        .count()
}

#[tokio::test]
async fn exact_log_wait_keeps_independent_totals_and_producer_candidate_without_acquiring_sql_or_cause() {
    let captures = captures(Case::Exact, 1_180_000).await;
    for (index, capture) in captures[3..].iter().enumerate() {
        let original = capture.verified_original().unwrap();
        let raw = CapturedRows::<culprit_core::Observation>::reconstruct(&original).unwrap().into_read();
        let read = StorageRead::from_source(original.source(), &raw.observations, true).unwrap();
        let summary = culprit_mssql::resources::space::report::explain(&read).unwrap().file_summary.unwrap();
        assert_eq!(summary.source_state, SourceState::Collected, "each original census is coherent before comparison");
        assert_eq!(summary.log_file_count, Some(1));
        let at = if index == 0 { "2020-01-01T12:00:00.5Z" } else { "2020-01-01T12:00:02.5Z" };
        assert!(
            summary
                .observed_at
                .as_deref()
                .is_some_and(|clock| ObservationBounds::new(clock, clock).is_some_and(|bounds| bounds.contains(at)))
        );
        let log = read
            .observations
            .iter()
            .find_map(|row| match &row.body {
                StoragePoint::OperationalSpace(space) if row.source == source_id::LOG_CAPACITY => Some(space),
                _ => None,
            })
            .unwrap();
        assert_eq!(log.observed_at, if index == 0 { "2020-01-01T12:00:00.75Z" } else { "2020-01-01T12:00:02.75Z" });
    }
    let report = explain(&captures);
    assert_eq!(report.stage, Some(CommitPipelineStage::LocalLogFlush));
    assert_eq!(report.wait_ms.as_deref(), Some("37"));
    assert_eq!(report.increases.len(), 2);
    assert!(report.increases.iter().any(|increase| matches!(increase,
        CommitPipelineIncrease::TransactionLogBytes { bytes, actor: Some(_), .. } if bytes=="16")));
    assert!(report.increases.iter().any(|increase| matches!(increase,
        CommitPipelineIncrease::CatalogLogAllocationBytes { bytes, .. } if bytes=="131072")));
    assert!(
        report
            .inputs
            .iter()
            .any(|input| input.context.as_ref().is_some_and(|context| context.database_writable.is_none()))
    );
    let revision = history(log_episode(&observe(&captures[0], None)), 1_180_020).await;
    let mut selected = vec![&revision];
    selected.extend(captures.iter());
    let output = project(&selected, vec![]).unwrap();
    output.validate().unwrap();
    let incident = &output.incidents[0];
    assert_eq!(incident.with(Role::Affected).len(), 1);
    // The server measured that its transaction wrote log. Which of its statements did isn't known.
    assert_eq!(incident.case.status, DerivedAttributionStatus::ActorOnly);
    let producer = incident.only(Role::Contributor);
    assert!(
        matches!(&producer.actor, Some(DerivedActor::Activity(actor)) if actor.request.is_none() && actor.transaction.as_deref()==Some("900"))
    );
    assert!(ran_before(producer) && incident.blames_no_statement());
    assert_eq!(producer.receipts().count(), 3);
    assert_eq!(producer.client.as_ref().unwrap().application.as_deref(), Some("native-log-producer"));
    assert!(!serde_json::to_string(incident).unwrap().contains("commit-private-canary"));
    assert!(incident.claimed().contains("flush"));
}

#[tokio::test]
async fn partial_denied_foreign_restart_and_single_points_withhold_increases_without_losing_original_gaps() {
    for (index, case) in
        [Case::SingleLifetime, Case::Partial, Case::Denied, Case::ForeignMember, Case::Restart].into_iter().enumerate()
    {
        let originals = captures(case, 1_181_000 + index as u64 * 10).await;
        let report = explain(&originals);
        assert_eq!(report.stage, Some(CommitPipelineStage::LocalLogFlush), "{case:?}");
        assert_eq!(transaction_count(&report), 0, "{case:?}");
        assert_eq!(allocation_count(&report), 0, "{case:?}");
        assert!(!report.limitations.is_empty());
        if case == Case::Denied {
            assert!(
                report
                    .inputs
                    .iter()
                    .any(|input| input.sources.iter().any(|source| source.state == SourceState::Unavailable))
            );
        }
        if matches!(case, Case::ForeignMember | Case::Restart) {
            assert!(report.inputs.iter().any(|input| input.binding == CommitPipelineContextBinding::Foreign));
        }
    }
}

#[tokio::test]
async fn role_clock_transaction_and_file_controls_are_independent_per_quantity() {
    for (index, case) in [
        Case::UnknownRole,
        Case::ChangedRole,
        Case::ReusedTransaction,
        Case::DecreasedBytes,
        Case::NativeClockBackwards,
    ]
    .into_iter()
    .enumerate()
    {
        let report = explain(&captures(case, 1_182_000 + index as u64 * 10).await);
        assert_eq!(transaction_count(&report), 0, "{case:?}");
        assert_eq!(
            allocation_count(&report),
            1,
            "a complete catalog endpoint quantity does not assert transaction/role continuity: {case:?}"
        );
    }
    let report = explain(&captures(Case::UnknownFileBasis, 1_182_100).await);
    assert_eq!(transaction_count(&report), 1);
    assert_eq!(allocation_count(&report), 0);
    for (index, case) in [Case::FileReplaced, Case::LogCapacityDenied].into_iter().enumerate() {
        let report = explain(&captures(case, 1_182_200 + index as u64 * 10).await);
        assert_eq!(
            allocation_count(&report),
            1,
            "complete type1 catalog sums survive independent log denial or file replacement: {case:?}"
        );
        assert!(!report.limitations.is_empty());
    }
    let report = explain(&captures(Case::MissingActor, 1_182_300).await);
    assert!(matches!(&report.increases[0], CommitPipelineIncrease::TransactionLogBytes { actor: None, .. }));
    let invalid = commit_pipeline_fixture(Case::DuplicateFile).originals.pop().unwrap();
    let observations = invalid.records.iter().map(|record| {
        let TelemetryRecord::Operational(point) = record else { panic!() };
        point
    });
    assert!(StorageRead::from_source(&invalid.source, observations, true).is_err());
}

#[tokio::test]
async fn postgres_wal_points_keep_zero_unknown_reset_and_mysql_totals_do_not_invent_a_commit_wait_stage() {
    for (index, case) in [Case::Postgres17, Case::Postgres18, Case::MysqlTotals].into_iter().enumerate() {
        let report = explain(&captures(case, 1_183_000 + index as u64 * 10).await);
        assert_eq!(report.stage, (case != Case::MysqlTotals).then_some(CommitPipelineStage::LocalLogSync), "{case:?}");
        let counters = report
            .facts
            .iter()
            .find_map(|fact| match fact {
                CommitPipelineFact::Counters { values, .. } => Some(values),
                _ => None,
            })
            .unwrap();
        assert_eq!(counters.len(), 1);
        assert_eq!(counters[0].sample.value.integer(), Some(0));
        assert_eq!(counters[0].sample.reset, ResetMarker::Unknown);
        assert_eq!(counters[0].sample.scope, MeasurementScope::Server);
        assert_eq!(
            counters[0].kind,
            if case == Case::MysqlTotals {
                CommitPipelineCounterKind::WrittenBytes
            } else {
                CommitPipelineCounterKind::SyncTime
            }
        );
        assert!(report.increases.is_empty());
    }
}

#[tokio::test]
async fn commit_context_requires_each_selected_stream_and_its_declared_native_population() {
    use culprit_core::analysis::commit_pipeline::explain_in;

    let captures = captures(Case::Exact, 1_184_800).await;
    let originals = captures.iter().map(|capture| capture.verified_original().unwrap()).collect::<Vec<_>>();
    let reference = originals[0].reference(0).unwrap();
    let owner = crate::fixture_admission::fixture_engine(originals[0].source().target.engine());
    let access = culprit_model::engine_access::EngineAccess::admitted(owner);
    let interpret = |originals: &[NativeProjection<'_>]| {
        let borrowed = originals.iter().collect::<Vec<_>>();
        explain_in(&borrowed, &reference, access)
    };
    let report = interpret(&originals).unwrap();
    assert!(report.stage.is_some());
    assert_eq!(transaction_count(&report), 1);

    // Every payload and receipt is intact. Only the authenticated stream declaration is contradicted.
    let mut accepted = Vec::new();
    for index in 0..originals.len() {
        let mut changed = originals.clone();
        let [(_, count)] = changed[index].streams.as_mut_slice() else { panic!() };
        *count += 1;
        if interpret(&changed).is_ok() {
            accepted.push((index, "count"));
        }
        changed[index].streams.clear();
        if interpret(&changed).is_ok() {
            accepted.push((index, "missing"));
        }
    }
    assert!(accepted.is_empty(), "accepted invalid commit stream declarations {accepted:?}");
}

/// The only answer that judges by the counters of one database is the one about the log. Refusing to answer is right
/// here. An answer without these counters would read as if the log had written nothing.
#[tokio::test]
async fn counters_of_a_database_that_do_not_hold_up_give_no_answer_about_the_log() {
    use crate::capture_fixtures::MssqlFact;
    use crate::capture_fixtures::performance_counters::database::{
        DatabasePerformanceCounterCase as Counters, database_performance_counter_evidence,
    };
    use culprit_core::analysis::commit_pipeline::explain_in;
    use culprit_core::telemetry::SourceObservation;

    let written = |report: &CommitPipelineReport| {
        report.facts.iter().any(|fact| {
            matches!(fact, CommitPipelineFact::Counters { values, .. }
                if values.iter().any(|value| value.kind == CommitPipelineCounterKind::WrittenBytes))
        })
    };
    for (index, case) in [Counters::Exact, Counters::Denied].into_iter().enumerate() {
        let sequence = 1_184_900 + index as u64 * 10;
        let (counters, rows) = database_performance_counter_evidence(case);
        // Both reads are about the same database of the same instance.
        let mut waits = commit_pipeline_fixture(Case::SingleLifetime).originals.remove(0);
        waits.source.target = counters.target.clone();
        waits.source.partition = counters.partition.clone();
        let SourceObservation::Activity { snapshot, .. } = &mut waits.source.observation else { panic!("a poll") };
        snapshot.epoch = counters.partition.native_epoch().map(str::to_owned);
        let name = counters.target.database().unwrap().database.clone();
        for row in &mut waits.records {
            let TelemetryRecord::Activity(row) = row else { panic!("only requests") };
            row.database = Some(name.clone());
        }
        let waits = Box::pin(retained(waits.source, waits.records, sequence)).await;
        let counters = Box::pin(retained(counters, rows, sequence + 1)).await;
        let waits = waits.verified_original().unwrap();
        let counters = counters.verified_original().unwrap();
        let access = culprit_model::engine_access::EngineAccess::admitted(crate::fixture_admission::fixture_engine(
            waits.source().target.engine(),
        ));
        let reference = waits.reference(0).unwrap();
        let answer = |counters: &NativeProjection<'_>| explain_in(&[&waits, counters], &reference, access);

        let report = answer(&counters).unwrap();
        assert_eq!(report.stage, Some(CommitPipelineStage::LocalLogFlush));
        assert_eq!(written(&report), case == Counters::Exact);
        let read = report.inputs.iter().find(|input| input.original == *counters.original()).unwrap();
        assert_eq!(read.binding, CommitPipelineContextBinding::SameNativeOwner);
        if case == Counters::Denied {
            // Nobody has to guess why no counter is there.
            assert_eq!(read.sources[0].state, SourceState::Unavailable);
            continue;
        }
        let mut foreign = counters.source().clone();
        let SourceObservation::Snapshot {
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(MssqlFact::DatabasePerformanceCountersScope {
                    native_database,
                    ..
                })),
            ..
        } = &mut foreign.observation
        else {
            panic!("these counters name their database")
        };
        native_database.id = "8".into();
        let mut of_another_database = counters.clone();
        of_another_database.source = &foreign;
        assert!(answer(&of_another_database).is_err());
        let mut with_another_body = counters.clone();
        replace_first_payload_digest(&mut with_another_body, digest(b"another-body"));
        assert!(answer(&with_another_body).is_err());
    }
}

/// One of the reads about the log is broken. The others say what they would say without it.
#[tokio::test]
async fn a_broken_read_of_the_log_costs_the_incident_only_what_that_one_knew() {
    let captures = captures(Case::Exact, 1_184_700).await;
    let originals: Vec<_> = captures.iter().map(|capture| capture.verified_original().unwrap()).collect();
    let episode = log_episode(&observe(&captures[0], None));
    let said = |originals: &[NativeProjection<'_>]| {
        let borrowed: Vec<_> = originals.iter().collect();
        let explanations = IncidentExplanations::new(&borrowed);
        explanations.from_what_is_usable(&episode, crate::fixture_admission::fixture_roster()).unwrap()
    };
    assert!(said(&originals).1.is_empty());
    for index in 1..originals.len() {
        let mut broken = originals.clone();
        let [(_, count)] = broken[index].streams.as_mut_slice() else { panic!("one stream") };
        *count += 1;
        let (mut answer, refused) = said(&broken);
        let [reason] = refused.as_slice() else { panic!("{index}: {refused:?}") };
        let named = CasePart::Log.missing(reason);
        assert!(answer.explanation.limitations.contains(&named), "{index}: {:?}", answer.explanation.limitations);
        answer.explanation.limitations.retain(|limit| *limit != named);
        broken.remove(index);
        assert_eq!(answer, said(&broken).0, "{index}");
    }
}

fn read_gap(original: &NativeProjection<'_>) -> [culprit_protocol::EvidenceGap; 1] {
    [culprit_protocol::EvidenceGap {
        stream: original.selected_streams().next(),
        batch_id: None,
        row_ordinal: None,
        reason: culprit_protocol::EvidenceGapReason::MissingRows,
    }]
}

fn replace_first_payload_digest(original: &mut NativeProjection<'_>, digest: String) {
    let point = &original.rows[0];
    original.rows[0] =
        culprit_evidence::original_projection::OriginalProjectionRecord::new(point.row(), point.row_ordinal(), digest);
}

#[tokio::test]
async fn commit_incident_rejects_another_frames_receipts_for_the_same_waiter_and_producer() {
    use culprit_checks::views::commit_pipeline::incident;
    use culprit_core::evidence::NativeRange;
    use culprit_evidence::original_projection::activity::RecordedActivity;

    let selected = captures(Case::Exact, 1_184_600).await;
    let other = captures(Case::Exact, 1_184_650).await;
    let original = selected[0].verified_original().unwrap();
    let activity = RecordedActivity::bind::<NativeRange>(&original, TelemetryRecord::activity_observation).unwrap();
    let frame = activity.frame().unwrap();
    let project = |report| incident(report, &frame);
    let mut report = explain(&selected);
    let mut foreign = explain(&other);
    let accepted = project(report.clone()).unwrap();
    assert_eq!(accepted.with(Role::Affected).len(), 1);
    assert_eq!(accepted.with(Role::Contributor).len(), 1);
    assert_eq!(report.actor, foreign.actor);
    assert_ne!(report.original, foreign.original);
    assert!(project(foreign.clone()).is_err());

    fn producer(
        report: &mut CommitPipelineReport,
    ) -> &mut culprit_protocol::reports::commit_pipeline::CommitPipelineProducerActor {
        report
            .increases
            .iter_mut()
            .find_map(|increase| match increase {
                CommitPipelineIncrease::TransactionLogBytes { actor, .. } => actor.as_deref_mut(),
                CommitPipelineIncrease::CatalogLogAllocationBytes { .. } => None,
            })
            .unwrap()
    }
    let current = producer(&mut report);
    let other = producer(&mut foreign);
    assert_eq!(current.actor, other.actor);
    assert_ne!(current.reference, other.reference);
    current.reference = other.reference.clone();
    assert!(project(report).is_err());
}

#[tokio::test]
async fn commit_wait_authority_requires_the_exact_primary_receipt_and_complete_activity_frame() {
    use culprit_core::analysis::commit_pipeline::explain_in;
    let captures = captures(Case::Exact, 1_184_500).await;
    let mut original = captures[0].verified_original().unwrap();
    let reference = original.reference(0).unwrap();
    let owner = crate::fixture_admission::fixture_engine(original.source().target.engine());
    let access = culprit_model::engine_access::EngineAccess::admitted(owner);

    let complete = explain_in(&[&original], &reference, access).unwrap();
    assert!(complete.stage.is_some());
    let gap = read_gap(&original);
    original.gaps = &gap;
    let partial = explain_in(&[&original], &reference, access).unwrap();
    assert_eq!(partial.original, reference);
    assert_eq!(partial.actor, complete.actor);
    assert_eq!(partial.observed_rows, complete.observed_rows);
    assert!(!partial.read_complete);
    assert_eq!(partial.stage, None);

    original.gaps = &[];
    let mut changed = reference.clone();
    changed.payload_sha256 = digest(b"another-original-activity-body").into();
    assert!(changed.is_valid());
    assert!(explain_in(&[&original], &changed, access).is_err());
    replace_first_payload_digest(&mut original, changed.payload_sha256.as_str().into());
    assert!(explain_in(&[&original], &changed, access).is_err());
}

#[tokio::test]
async fn missing_body_and_altered_exact_row_reference_cannot_supply_complete_context_or_current_cause() {
    let captures = captures(Case::Exact, 1_184_000).await;
    let mut originals = captures.iter().map(|capture| capture.verified_original().unwrap()).collect::<Vec<_>>();
    let reference = originals[0].reference(0).unwrap();
    let gap = read_gap(&originals[2]);
    originals[2].gaps = &gap;
    let owner = crate::fixture_admission::fixture_engine(originals[0].source().target.engine());
    let access = culprit_model::engine_access::EngineAccess::admitted(owner);
    let report =
        culprit_core::analysis::commit_pipeline::explain_in(&originals.iter().collect::<Vec<_>>(), &reference, access)
            .unwrap();
    assert_eq!(transaction_count(&report), 0);
    assert_eq!(allocation_count(&report), 1);
    replace_first_payload_digest(&mut originals[2], digest(b"different-original-body"));
    assert!(
        culprit_core::analysis::commit_pipeline::explain_in(&originals.iter().collect::<Vec<_>>(), &reference, access)
            .is_err()
    );
}

#[tokio::test]
async fn local_recovery_epoch_supports_exact_endpoint_differences_without_a_global_database_namespace() {
    for (index, case) in [
        Case::Exact,
        Case::Partial,
        Case::Denied,
        Case::ForeignMember,
        Case::Restart,
        Case::ReusedTransaction,
        Case::UnknownRole,
        Case::ChangedRole,
    ]
    .into_iter()
    .enumerate()
    {
        let mut originals = Vec::new();
        for (offset, mut original) in commit_pipeline_fixture(case).originals.into_iter().enumerate() {
            let CollectionTarget::Database(database) = &mut original.source.target else { panic!() };
            database.incarnation = None;
            originals.push(
                Box::pin(retained(original.source, original.records, 1_186_000 + index as u64 * 10 + offset as u64))
                    .await,
            );
        }
        let initial = originals[0].source().activity_read_context().unwrap();
        assert!(initial.has_qualified_local_owner());
        assert!(LocalResourceReadScope::from_context(&initial).is_ok());
        assert!(!SourcePartition::Target.identifies_database(&initial.target));
        let report = explain(&originals);
        assert_eq!(transaction_count(&report), if case == Case::Exact { 1 } else { 0 }, "{case:?}");
        let allocation = matches!(case, Case::Exact | Case::ReusedTransaction | Case::UnknownRole | Case::ChangedRole);
        assert_eq!(allocation_count(&report), if allocation { 1 } else { 0 }, "{case:?}");
        if case == Case::Exact {
            assert!(report.increases.iter().any(|increase| matches!(increase,
                CommitPipelineIncrease::TransactionLogBytes { bytes, actor: Some(_), .. } if bytes == "16")));
            let revision = history(log_episode(&observe(&originals[0], None)), 1_187_000).await;
            let mut selected = vec![&revision];
            selected.extend(originals.iter());
            let diagnosis = project(&selected, vec![]).unwrap();
            diagnosis.validate().unwrap();
            let incident = &diagnosis.incidents[0];
            assert_eq!(incident.with(Role::Affected).len(), 1);
            assert!(ran_before(incident.only(Role::Contributor)) && incident.blames_no_statement());
        }
    }
}

#[tokio::test]
async fn resolved_log_incident_retains_the_original_wait_and_candidates_without_reopening_a_source() {
    let captures = captures(Case::Exact, 1_185_000).await;
    let initial = observe(&captures[0], None);
    let episode = log_episode(&initial);
    let mut negative = commit_pipeline_fixture(Case::Exact).originals.remove(0);
    let SourceObservation::Activity { snapshot: header, header: None, scope: None } = &mut negative.source.observation
    else {
        panic!()
    };
    header.at = "2020-01-01T12:00:04Z".into();
    header.observed_from = header.at.clone();
    header.observed_until = header.at.clone();
    // A still-visible faster request is uncertainty, not recovery. This complete original instead
    // proves that the exact request ended while the independently observed producer session remains.
    let ended = episode.signal.activity_key().unwrap();
    negative.records.retain(|row| !matches!(row, TelemetryRecord::Activity(actor) if &actor.key == ended));
    let remaining = u32::try_from(negative.records.len()).unwrap();
    let SourceObservation::Activity { snapshot: header, header: None, scope: None } = &mut negative.source.observation
    else {
        panic!()
    };
    header.observations = remaining;
    header.native_rows = remaining;
    header.coverage = StateSourceCoverage::collected(negative.source.source.clone(), remaining);
    assert!(!negative.records.iter().any(|row| matches!(row, TelemetryRecord::Activity(actor) if &actor.key == ended)));
    let negative = retained(negative.source, negative.records, 1_185_010).await;
    let update = observe(&negative, Some(&initial.checkpoint));
    let revision = update.revisions.into_iter().find(|revision| revision.episode.id == episode.id).unwrap();
    assert_eq!(revision.episode.lifecycle, DiagnosticLifecycle::Resolved);
    let archived = history_revision(revision, 1_185_020).await;
    let mut selected = vec![&archived, &negative];
    selected.extend(captures.iter());
    let output = project(&selected, vec![]).unwrap();
    let incident = &output.incidents[0];
    assert_eq!(incident.entry.lifecycle, DiagnosticLifecycle::Resolved);
    assert!(incident.only(Role::Affected).receipts().any(|receipt| *receipt == episode.first));
    assert_eq!(incident.with(Role::Contributor).len(), 1);
    assert!(incident.blames_no_statement());
}

#[tokio::test]
async fn all_commit_pipeline_hops_downstream_context_and_instant_init_growth_boundaries_reach_gold_honestly() {
    // 1. Every MSSQL commit-stage hop produces its exact per-hop Gold mechanism & action without blaming a statement
    // or diagnosing a zero-initialization freeze from <= 64 MiB log allocation growth.
    for (idx, (native_wait, wait_class, expected_stage, expected_mech_key, expected_action_key)) in [
        (
            "LOGBUFFER",
            None,
            CommitPipelineStage::LogBufferSpace,
            key!("view.commit_pipeline.stage.buffer"),
            key!("view.commit_pipeline.action.local"),
        ),
        (
            "WRITELOG",
            None,
            CommitPipelineStage::LocalLogFlush,
            key!("view.commit_pipeline.stage.flush"),
            key!("view.commit_pipeline.action.local"),
        ),
        (
            "LOGMGR_RESERVE_APPEND",
            None,
            CommitPipelineStage::LogSpaceReuse,
            key!("view.commit_pipeline.stage.reuse"),
            key!("view.commit_pipeline.action.reuse"),
        ),
        (
            "HADR_SYNC_COMMIT",
            None,
            CommitPipelineStage::SynchronousHardeningAcknowledgement,
            key!("view.commit_pipeline.stage.remote_hardening"),
            key!("view.commit_pipeline.action.remote"),
        ),
        (
            "LOG_RATE_GOVERNOR",
            Some(ActivityWaitClass::LogRateGovernance),
            CommitPipelineStage::RateGovernance { component: None },
            key!("view.commit_pipeline.stage.governance"),
            key!("view.commit_pipeline.action.governance"),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut fixture = commit_pipeline_fixture(Case::Exact);
        {
            let TelemetryRecord::Activity(actor) = &mut fixture.originals[0].records[0] else { panic!() };
            let wait = actor.wait.as_mut().unwrap();
            wait.native_type = Some(native_wait.into());
            wait.class = wait_class;
        }
        let primary_target = fixture.originals[0].source.target.clone();
        let primary_partition = fixture.originals[0].source.partition.clone();
        let primary_incarnation = primary_target.database().unwrap().incarnation.clone().unwrap();

        // Attach same-owner FileIo (log stall), ConfiguredLogRateLimits, and HyperscaleLogComponent context captures
        // to prove downstream context enriches reasons without turning correlated points into culprit queries.
        let (mut io_src, mut io_rows) = crate::capture_fixtures::file_io::file_io_evidence_cases().remove(0);
        io_src.target = primary_target.clone();
        io_src.partition = primary_partition.clone();
        io_rows.retain(|r| matches!(r, TelemetryRecord::Operational(op) if matches!(&op.body, culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::FileIo(f))) if f.kind == culprit_model::FileKind::Log)));
        if let SourceObservation::Snapshot { snapshot: hdr, header: None, scope: None } = &mut io_src.observation {
            hdr.records = io_rows.len() as u32;
            hdr.sources[0] = StateSourceCoverage::collected(hdr.sources[0].source.clone(), io_rows.len() as u32);
        }

        let (mut rate_src, mut rate_rows) =
            crate::capture_fixtures::mssql_configured_log_rates::configured_log_rate_evidence_cases().remove(0);
        rate_src.target = primary_target.clone();
        rate_src.partition = primary_partition.clone();
        rate_rows.retain(|r| matches!(r, TelemetryRecord::Operational(op) if matches!(&op.body, culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::ConfiguredLogRateLimits(_))))));
        for rec in &mut rate_rows {
            if let TelemetryRecord::Operational(op) = rec
                && let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::ConfiguredLogRateLimits(point),
                )) = &mut op.body
            {
                point.database_incarnation = primary_incarnation.clone();
                op.key = point.key().unwrap();
            }
        }
        if let SourceObservation::Snapshot { snapshot: hdr, header: None, scope: None } = &mut rate_src.observation {
            hdr.records = rate_rows.len() as u32;
            hdr.sources =
                vec![StateSourceCoverage::observed(CONFIGURED_LOG_RATES_SOURCE.into(), rate_rows.len() as u32, false)];
        }

        let (mut hs_src, mut hs_rows) =
            crate::capture_fixtures::hyperscale_log_components::hyperscale_log_component_evidence_cases().remove(0);
        hs_src.target = primary_target;
        hs_src.partition = primary_partition;
        for rec in &mut hs_rows {
            if let TelemetryRecord::Operational(op) = rec
                && let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::HyperscaleLogComponent(point),
                )) = &mut op.body
            {
                point.database_incarnation = primary_incarnation.clone();
                op.key = point.key().unwrap();
            }
        }

        fixture.originals.push(crate::capture_fixtures::commit_pipeline::CommitPipelineOriginalFixture {
            source: io_src,
            records: io_rows,
        });
        fixture.originals.push(crate::capture_fixtures::commit_pipeline::CommitPipelineOriginalFixture {
            source: rate_src,
            records: rate_rows,
        });
        fixture.originals.push(crate::capture_fixtures::commit_pipeline::CommitPipelineOriginalFixture {
            source: hs_src,
            records: hs_rows,
        });

        let seq_base = 1_190_000 + (idx as u64) * 20;
        let mut caps = Vec::new();
        for (offset, orig) in fixture.originals.into_iter().enumerate() {
            caps.push(Box::pin(retained(orig.source, orig.records, seq_base + offset as u64)).await);
        }
        let report = explain(&caps);
        assert_eq!(report.stage, Some(expected_stage), "{native_wait}");
        let rev = history(log_episode(&observe(&caps[0], None)), seq_base + 15).await;
        let mut selected = vec![&rev];
        selected.extend(caps.iter());
        let out = project(&selected, vec![]).unwrap();
        out.validate().unwrap();
        let [inc] = out.incidents.as_slice() else { panic!() };
        assert!(inc.blames_no_statement(), "{native_wait}");
        assert!(inc.claimed().contains(&culprit_model::i18n::t(expected_mech_key, &[])), "{native_wait}");
        assert!(inc.developer_action.contains(&culprit_model::i18n::t(expected_action_key, &[])), "{native_wait}");
        assert!(inc.entry.reasons.iter().any(|text| text.as_str() == t!("view.commit_pipeline.limit.io")));
        assert!(
            inc.entry
                .reasons
                .iter()
                .any(|text| text.as_str() == t!("view.commit_pipeline.context.configuration_limit"))
        );
        assert!(inc.entry.reasons.iter().any(|text| text.as_str() == t!("view.commit_pipeline.context.hyperscale")));
        // Instant log initialization boundary: <= 64 MiB growth (131,072 bytes here) never diagnoses a zero-init freeze.
        assert!(inc.entry.reasons.iter().any(|text| text.as_str() == t!("view.commit_pipeline.limit.growth")));
        assert!(!inc.claimed().to_ascii_lowercase().contains("zero-init"));
    }

    // 2. Every PostgreSQL commit-stage hop (WALWrite, WALSync, WALInitWrite, WALInitSync, IPC: SyncRep)
    // maps to its distinct Gold stage mechanism and action while blaming no statement.
    for (idx, (native_wait, expected_stage, expected_mech_key, expected_action_key)) in [
        (
            "IO: WALWrite",
            CommitPipelineStage::LocalLogWrite,
            key!("view.commit_pipeline.stage.write"),
            key!("view.commit_pipeline.action.local"),
        ),
        (
            "IO: WALSync",
            CommitPipelineStage::LocalLogSync,
            key!("view.commit_pipeline.stage.sync"),
            key!("view.commit_pipeline.action.local"),
        ),
        (
            "IO: WALInitWrite",
            CommitPipelineStage::SegmentInitializationWrite,
            key!("view.commit_pipeline.stage.initialization"),
            key!("view.commit_pipeline.action.initialization"),
        ),
        (
            "IO: WALInitSync",
            CommitPipelineStage::SegmentInitializationSync,
            key!("view.commit_pipeline.stage.initialization"),
            key!("view.commit_pipeline.action.initialization"),
        ),
        (
            "IPC: SyncRep",
            CommitPipelineStage::SynchronousAcknowledgement,
            key!("view.commit_pipeline.stage.remote"),
            key!("view.commit_pipeline.action.remote"),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut fixture = commit_pipeline_fixture(Case::Postgres18);
        {
            let TelemetryRecord::Activity(actor) = &mut fixture.originals[0].records[0] else { panic!() };
            actor.elapsed_ms = Some(culprit_model::Counter::new(400_000));
            actor.wait.as_mut().unwrap().native_type = Some(native_wait.into());
        }
        let seq_base = 1_191_000 + (idx as u64) * 10;
        let mut caps = Vec::new();
        for (offset, orig) in fixture.originals.into_iter().enumerate() {
            caps.push(Box::pin(retained(orig.source, orig.records, seq_base + offset as u64)).await);
        }
        let report = explain(&caps);
        assert_eq!(report.stage, Some(expected_stage), "{native_wait}");
        let rev = history(log_episode(&observe(&caps[0], None)), seq_base + 5).await;
        let mut selected = vec![&rev];
        selected.extend(caps.iter());
        let out = project(&selected, vec![]).unwrap();
        out.validate().unwrap();
        let [inc] = out.incidents.as_slice() else { panic!() };
        assert!(inc.blames_no_statement(), "{native_wait}");
        assert!(inc.claimed().contains(&culprit_model::i18n::t(expected_mech_key, &[])), "{native_wait}");
        assert!(inc.developer_action.contains(&culprit_model::i18n::t(expected_action_key, &[])), "{native_wait}");
    }
}

#[cfg(feature = "collector")]
mod automatic_context;

mod intervals;
