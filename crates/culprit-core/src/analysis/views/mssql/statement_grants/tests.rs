use super::{SourceOutcome, StatementGrantSnapshot, explain, explain_read};
use crate::analysis::statement_grant_fixture;
use crate::telemetry::SourceObservation;
use culprit_model::Counter;
use culprit_model::ErrorCode;
use culprit_model::{coverage::SourceState, plan::DefinitionPayload};
use culprit_model::{coverage::StateSourceCoverage, plan::PayloadUnavailable};
use culprit_model::{
    i18n::{Message, MessageValue},
    t,
};
use culprit_protocol::SourcePartition;

fn read() -> StatementGrantSnapshot {
    statement_grant_fixture::read(&crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL))
}

#[test]
fn exact_entry_and_read_references_preserve_native_rows_without_copying_statement_payloads() {
    let read = read();
    let original = read.clone();
    let report = explain(std::slice::from_ref(&read), &[]).unwrap();
    let entry = &report.entries[0];
    assert_eq!(entry.snapshot_key, read.key().unwrap());
    assert_eq!(entry.observation_key, read.observations[0].context.identity.row_name().unwrap().into_text());
    assert_eq!(entry.identity, read.observations[0].context.identity);
    assert!(entry.title.render().contains("SELECT value FROM dbo.grant_input"));
    assert!(entry.explanation.render().contains("2.0 GB") && entry.explanation.render().contains("40.0 MB"));
    let SourceObservation::Snapshot { snapshot: description, header: None, scope: None } =
        &read.description.observation
    else {
        panic!()
    };
    assert_eq!(report.reads[0].coverage, description.sources);
    assert_eq!(read, original, "derived output must not rewrite raw SQL, native clocks, values or coverage");
    assert!(serde_json::to_value(entry).unwrap().get("statement").is_none());
}

#[test]
fn independent_failed_reads_and_partial_positive_rows_keep_their_own_coverage() {
    let good = read();
    let mut failed = good.clone();
    failed.capture.observation_id = "failed-grant-read".into();
    failed.observations.clear();
    let source = failed.description.source.clone();
    let SourceObservation::Snapshot { snapshot: description, header: None, scope: None } =
        &mut failed.description.observation
    else {
        panic!()
    };
    description.records = 0;
    description.sources = vec![StateSourceCoverage::unavailable(source, ErrorCode::PermissionDenied, None)];
    let outcome = SourceOutcome {
        source: culprit_model::SourceId::parse(culprit_mssql::read_sources::activity::STATEMENT_GRANTS.id)
            .expect("a valid source identifier"),
        state: SourceState::Partial,
        reason: Some(culprit_model::LocalizedText::engine("One native selection failed")),
    };
    let report = explain(&[good, failed], std::slice::from_ref(&outcome)).unwrap();
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.reads.len(), 2);
    assert_eq!(report.sources, vec![outcome]);
    assert!(report.reads.iter().any(|read| read.coverage[0].error_code == Some(ErrorCode::PermissionDenied)));
    assert!(report.limitations.iter().any(|message| matches!(message, Message::Catalog { key, .. } if key == "view.statement_grants.limit.source_unavailable")));
}

#[test]
fn missing_statement_and_unknown_owner_keep_positive_measurements_without_ownership_claims() {
    let mut read = read();
    read.description.partition = SourcePartition::InstanceLocal { member: None, epoch: None };
    read.observations[0].statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
    let report = explain(std::slice::from_ref(&read), &[]).unwrap();
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.entries[0].title.render(), t!("view.statement_grants.entry.unknown"));
    assert!(report.entries[0].metrics.iter().any(|metric| metric.is("check.memory_grant.metric.reserved")));
    assert!(
        report.limitations.iter().any(
            |message| matches!(message, Message::Catalog { key, .. } if key == "view.statement_grants.limit.owner")
        )
    );
}

#[test]
fn absent_totals_or_zero_executions_cannot_authorize_per_execution_means() {
    for missing_total in [false, true] {
        let mut read = read();
        if missing_total {
            read.observations[0].total_used_kibibytes = None;
        } else {
            read.observations[0].executions = Some(Counter::new(0));
            read.observations[0].total_grant_kibibytes = Some(Counter::new(0));
            read.observations[0].total_used_kibibytes = Some(Counter::new(0));
        }
        let report = explain(&[read], &[]).unwrap();
        assert!(!report.entries[0].metrics.iter().any(
            |metric| metric.is("check.memory_grant.metric.reserved") || metric.is("check.memory_grant.metric.used")
        ));
        assert_eq!(
            report.entries[0].explanation.render(),
            t!("view.statement_grants.entry.unmeasured") + " " + &t!("view.statement_grants.entry.last")
        );
    }
}

#[test]
fn exact_native_counts_above_floating_point_precision_are_not_rounded() {
    let mut read = read();
    let row = &mut read.observations[0];
    row.executions = Some(Counter::new(9_007_199_254_740_993));
    row.total_grant_kibibytes = Some(Counter::new(u64::MAX));
    row.total_used_kibibytes = Some(Counter::new(9_007_199_254_740_993));
    let report = explain(&[read], &[]).unwrap();
    let metrics = &report.entries[0].metrics;
    assert_eq!(
        metrics.iter().find(|metric| metric.is("check.memory_grant.metric.runs")).unwrap().text.as_deref(),
        Some("9007199254740993")
    );
    assert_eq!(
        metrics.iter().find(|metric| metric.is("view.statement_grants.metric.total_grant")).unwrap().text.as_deref(),
        Some("18446744073709551615 KiB")
    );
    assert!(report.entries[0].explanation.render().contains("9007199254740993"));
    assert!(metrics.iter().all(|metric| metric.value.is_finite()));
}

#[test]
fn unavailable_zero_handle_counters_remain_an_explicit_unmeasured_entry() {
    let mut read = read();
    let row = &mut read.observations[0];
    row.context.identity.plan_handle = "0x0000".into();
    row.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    row.executions = None;
    row.total_grant_kibibytes = None;
    row.total_used_kibibytes = None;
    row.last_grant_kibibytes = None;
    row.last_used_kibibytes = None;
    row.min_grant_kibibytes = None;
    row.min_used_kibibytes = None;
    row.max_grant_kibibytes = None;
    row.max_used_kibibytes = None;
    let report = explain(&[read], &[]).unwrap();
    assert_eq!(report.entries.len(), 1);
    assert!(report.entries[0].metrics.is_empty());
    assert_eq!(report.entries[0].explanation.render(), t!("view.statement_grants.entry.unmeasured"));
}

#[test]
fn inconsistent_or_conflicting_original_reads_are_rejected_before_derived_claims() {
    let read = read();
    let mut conflicting = read.clone();
    conflicting.observations[0].total_used_kibibytes = Some(Counter::new(0));
    assert_eq!(read.key().unwrap(), conflicting.key().unwrap());
    assert!(explain(&[read.clone(), conflicting], &[]).is_err());
    let mut invalid = read.clone();
    let DefinitionPayload::Available { sha256, .. } = &mut invalid.observations[0].statement else { panic!() };
    *sha256 = culprit_model::Digest::parse(&"0".repeat(64)).unwrap();
    assert!(explain(&[invalid], &[]).is_err());
    let mut invalid = read;
    let SourceObservation::Snapshot { snapshot: description, header: None, scope: None } =
        &mut invalid.description.observation
    else {
        panic!()
    };
    description.sources[0].state = SourceState::Unavailable;
    assert!(explain(&[invalid], &[]).is_err());
}

#[test]
fn statement_titles_are_bounded_without_changing_the_original_complete_payload() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let grammar = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar();
    // Every identifier must fit the byte budget independently of the title's character budget.
    let first = format!("SELECT [{}],", "éa".repeat(40));
    let exact = format!("{first} [{}b]", "éb".repeat(33));
    assert_eq!(exact.chars().count(), 160);
    for (text, expected) in [
        (format!("{exact}, [next_column] FROM dbo.orders"), format!("{exact}…")),
        (format!("{first} [name_{}] FROM dbo.orders", "éaa".repeat(30)), format!("{first}…")),
    ] {
        let mut read = read();
        read.observations[0].context.source_text_bytes = Some(Counter::new(text.encode_utf16().count() as u64 * 2));
        read.observations[0].statement = DefinitionPayload::sql_with_grammar(&text, grammar);
        let report = explain(std::slice::from_ref(&read), &[]).unwrap();
        let Message::Catalog { arguments, .. } = &report.entries[0].title else { panic!() };
        let MessageValue::Text(display) = &arguments["statement"] else { panic!() };
        let DefinitionPayload::Available { text: original, .. } = &read.observations[0].statement else { panic!() };
        assert_eq!(original, &text);
        assert_eq!(display, &expected);
    }
    let oversize = format!("SELECT [{}] FROM dbo.orders", "é".repeat(80));
    let DefinitionPayload::Available { text, .. } = DefinitionPayload::sql_with_grammar(&oversize, grammar) else {
        panic!("expected a masked statement");
    };
    assert_eq!(text, "SELECT … FROM dbo.orders");
}

#[test]
fn partial_archive_decoding_preserves_the_original_header_and_readable_positive_entries() {
    let mut read = read();
    let SourceObservation::Snapshot { snapshot: description, header: None, scope: None } =
        &mut read.description.observation
    else {
        panic!()
    };
    description.records = 2;
    description.sources[0] = StateSourceCoverage::collected(description.sources[0].source.clone(), 2);
    let original = read.description.clone();
    assert!(
        explain(std::slice::from_ref(&read), &[]).is_err(),
        "a complete-read declaration cannot omit original rows"
    );
    let source = SourceOutcome {
        source: culprit_model::SourceId::parse(&read.description.source).unwrap(),
        state: SourceState::Partial,
        reason: None,
    };
    let report = explain_read(&[read], &[source], false).unwrap();
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.sources[0].state, SourceState::Partial);
    assert_eq!(report.reads[0].coverage[0].state, SourceState::Collected);
    assert_eq!(report.reads[0].coverage[0].records, 2);
    assert!(!report.reads[0].read_complete);
    let SourceObservation::Snapshot { snapshot: description, header: None, scope: None } = &original.observation else {
        panic!()
    };
    assert_eq!(report.reads[0].coverage, description.sources);
}
