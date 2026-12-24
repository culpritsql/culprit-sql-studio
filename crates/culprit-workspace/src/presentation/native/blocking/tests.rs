use super::*;
use crate::capture_fixtures::blocking::BlockingCase;
use crate::capture_fixtures::blocking::blocking_evidence;
use culprit_core::telemetry::*;
use culprit_model::coverage::SourceState;
use culprit_model::{i18n::ReportText, t};
use culprit_protocol::ActivityWaitOwner;

fn report(case: BlockingCase) -> BlockingReport {
    let (source, rows) = blocking_evidence(case);
    let rows = rows
        .iter()
        .map(|row| {
            let TelemetryRecord::Activity(observation) = row else { panic!("canonical native Activity corpus") };
            ActivityFrameRow { observation, reference: None }
        })
        .collect::<Vec<_>>();
    culprit_core::analysis::focused_blocking::explain_in_roster(
        &source,
        &rows,
        true,
        &culprit_portable_roster::builtin_roster(),
    )
    .unwrap()
}

#[test]
fn prepared_zero_is_transaction_ownership_not_a_session_and_request_generation_is_never_discarded() {
    let report = report(BlockingCase::PreparedOwner);
    let text = blocking(&report);
    assert!(text.contains(&t!("evidence.cli.blocking_owner.prepared", id = "\"0\"")));
    assert!(!text.contains(&session("0", None)));
    assert!(text.contains(&report.original.record_id));
    let request = report.relationships[0].waiter.request.as_ref().unwrap();
    assert!(text.contains(&format!("{:?}", request.generation)));
    assert!(text.contains(&format!("{:?}", report.relationships[0].waiter.session.generation)));
    assert!(text.contains(&t!("view.blocking.limit.prepared")));
    assert!(text.contains(report.investigation.as_str()) && text.contains(report.verify.as_str()));
}

#[test]
fn same_native_pid_with_known_and_unknown_generation_keeps_distinct_typed_owner_context() {
    let known =
        owner(&ActivityWaitOwner::Session { id: "43".into(), generation: Some("native-backend-generation".into()) });
    let unknown = owner(&ActivityWaitOwner::Session { id: "43".into(), generation: None });
    assert_ne!(known, unknown);
    assert!(known.contains("native-backend-generation"));
    assert_eq!(unknown, t!("evidence.cli.blocking_session_unknown", id = "\"43\""));
    let text = blocking(&report(BlockingCase::HiddenOwner));
    assert!(text.contains(&t!("evidence.cli.blocking_context_unavailable")));
    assert!(!text.contains("VACUUM orders"));
}

#[test]
fn a_same_session_native_relationship_is_visible_without_a_fabricated_graph_or_healthy_summary() {
    let mut report = report(BlockingCase::Matched);
    let waiter = report.relationships[0].waiter.session.clone();
    report.relationships[0].owner = ActivityWaitOwner::Session { id: waiter.id, generation: Some(waiter.generation) };
    report.blocking = None;
    report.limitations.push(culprit_model::message!("view.blocking.limit.self_session").into());
    let text = blocking(&report);
    assert!(text.contains(&request(&report.relationships[0].waiter)));
    assert!(text.contains(&t!("view.blocking.limit.self_session")));
    assert!(text.contains(report.summary.as_str()));
    assert!(text.contains(&t!("evidence.cli.source_partial")));
    assert_eq!(text.matches('•').count(), 1);
}

#[test]
fn text_bounds_rendering_without_changing_native_counts_or_losing_read_and_original_scope_limitations() {
    let mut report = report(BlockingCase::UnverifiedOriginal);
    // Presentation-only expansion: all native acquisition and inference remain in the shared corpus/view.
    let edge = report.relationships[0].clone();
    report.relationships = (0..8)
        .map(|ordinal| {
            let mut copy = edge.clone();
            copy.waiter.request.as_mut().unwrap().id = ordinal.to_string();
            copy
        })
        .collect();
    let graph = report.blocking.as_mut().unwrap();
    let chain = graph.chains[0].clone();
    graph.chains = (0..8)
        .map(|ordinal| {
            let mut copy = chain.clone();
            copy.tree.key = format!("controlled-graph-key-{ordinal}");
            copy.headline = ReportText::display_only(format!("controlled-chain-{ordinal}"));
            copy.advice = ReportText::display_only("é".repeat(4096));
            copy
        })
        .collect();
    report.limitations.push(culprit_model::message!("view.blocking.limit.read").into());
    let text = blocking(&report);
    assert_eq!(text.matches('•').count(), 2 * crate::presentation::text::BRIEF_FINDING_LIMIT);
    assert!(text.contains(&t!(
        "evidence.cli.blocking_counts",
        native = "2",
        observed = "2",
        retained = "8",
        shown = "3"
    )));
    assert!(text.contains(&t!("evidence.cli.blocking_chains", retained = "8", shown = "3")));
    assert!(!text.contains("controlled-chain-3"));
    assert!(text.contains(&t!("view.blocking.limit.original_scope")));
    assert!(text.contains(&t!("view.blocking.limit.read")));
    assert!(text.len() < 32 * 1024);
}

#[test]
fn actual_archive_row_loss_and_native_unavailability_remain_unknown_with_independent_coverage() {
    let (source, _) = blocking_evidence(BlockingCase::Matched);
    let missing = culprit_core::analysis::focused_blocking::explain_in_roster(
        &source,
        &[],
        false,
        &culprit_portable_roster::builtin_roster(),
    )
    .unwrap();
    let text = blocking(&missing);
    assert!(!missing.read_complete);
    assert_eq!(missing.source_state, SourceState::Partial);
    assert!(text.contains(&t!("view.blocking.summary.read_gap")));
    assert!(text.contains(&t!(
        "evidence.cli.blocking_counts",
        native = "2",
        observed = "0",
        retained = "0",
        shown = "0"
    )));
    let unavailable = blocking(&report(BlockingCase::Unavailable));
    assert!(unavailable.contains(&t!("evidence.cli.source_unavailable")));
    assert!(unavailable.contains(&t!("view.blocking.summary.unavailable")));
    let ended = report(BlockingCase::RequestMissing);
    assert!(blocking(&ended).contains(&t!("view.blocking.limit.request_end")));
}

#[test]
fn typed_native_queue_words_reach_the_existing_blocking_output_without_acquiring_sql_or_action_authority() {
    let (source, records) = crate::capture_fixtures::metadata_queue::metadata_queue_evidence(
        crate::capture_fixtures::metadata_queue::MetadataQueueCase::Observed,
    );
    let rows = records
        .iter()
        .map(|row| match row {
            TelemetryRecord::Activity(point) => ActivityFrameRow { observation: point, reference: None },
            _ => unreachable!(),
        })
        .collect::<Vec<_>>();
    let report = culprit_core::analysis::focused_blocking::explain_in_roster(
        &source,
        &rows,
        true,
        &culprit_portable_roster::builtin_roster(),
    )
    .unwrap();
    let text = blocking(&report);
    assert!(text.contains(report.metadata_queue.summary.as_str()));
    for case in &report.metadata_queue.explanations {
        assert!(text.contains(case.victim_summary.as_str()));
        assert!(text.contains(case.mechanism.as_str()));
        assert!(text.contains(case.investigation.as_str()));
        assert!(text.contains(case.verify.as_str()));
    }
    assert!(text.contains(&t!("view.metadata_queue.limit.sql")));
    assert!(text.contains(&t!("view.metadata_queue.limit.point")));
    assert!(!text.contains("unrelated_current_work"));
}

#[test]
fn output_blocking_words_keep_native_owner_and_acquiring_statement_limits_for_same_corpus() {
    use crate::capture_fixtures::output_blocking::OutputBlockingCaseFixture as Case;
    use crate::capture_fixtures::output_blocking::output_blocking_fixture;
    for case in [Case::Mssql, Case::PgRelation, Case::Mars, Case::UnknownRoster] {
        let fixture = output_blocking_fixture(case);
        let rows = fixture
            .records
            .iter()
            .map(|row| {
                let TelemetryRecord::Activity(observation) = row else { panic!() };
                ActivityFrameRow { observation, reference: None }
            })
            .collect::<Vec<_>>();
        let report = culprit_core::analysis::focused_blocking::explain_in_roster(
            &fixture.source,
            &rows,
            true,
            &culprit_portable_roster::builtin_roster(),
        )
        .unwrap();
        let original = serde_json::to_value(&report).unwrap();
        let text = blocking(&report);
        assert!(text.contains(&report.output_retention.summary));
        assert!(text.contains(&t!("view.output_blocking.limit.cause")));
        assert!(text.contains(&t!("view.output_blocking.limit.sql")));
        assert_eq!(serde_json::to_value(&report).unwrap(), original);
        assert!(!text.contains("output-lock-private-canary"));
    }
}

#[test]
fn same_object_ticket_candidates_reach_existing_output_with_the_native_pending_edge_and_sql_limits() {
    use crate::capture_fixtures::mysql_metadata_context::MetadataLockContextCase;
    use crate::capture_fixtures::mysql_metadata_context::metadata_lock_context_evidence;
    for case in [MetadataLockContextCase::Mysql, MetadataLockContextCase::Mariadb, MetadataLockContextCase::Prefix] {
        let (source, records) = metadata_lock_context_evidence(case);
        let rows = records
            .iter()
            .map(|record| match record {
                TelemetryRecord::Activity(actor) => ActivityFrameRow { observation: actor, reference: None },
                _ => panic!(),
            })
            .collect::<Vec<_>>();
        let report = culprit_core::analysis::focused_blocking::explain_in_roster(
            &source,
            &rows,
            true,
            &culprit_portable_roster::builtin_roster(),
        )
        .unwrap();
        let original = serde_json::to_value(&report).unwrap();
        let text = blocking(&report);
        assert!(text.contains(report.metadata_queue.summary.as_str()));
        assert!(text.contains(&t!("view.metadata_queue.issue.pending_native")));
        for words in &report.metadata_queue.explanations {
            assert!(text.contains(words.mechanism.as_str()));
            assert!(text.contains(words.investigation.as_str()));
            assert!(text.contains(words.verify.as_str()));
        }
        assert!(report.metadata_queue.evidence.cascades.is_empty());
        assert!(!text.contains("mdl-private-canary"));
        assert_eq!(serde_json::to_value(&report).unwrap(), original);
    }
}
