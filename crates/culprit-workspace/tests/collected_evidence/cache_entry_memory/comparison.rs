//! Reuse the stored native-shaped corpus and canonical capture owner; no native cache mutation is claimed.

use super::*;
use culprit_model::{error::ErrorDetail, error_detail::DeliveryProblem, plan::digest};
use culprit_protocol::{SourcePartition, TelemetryStream};

#[tokio::test]
async fn original_selected_populations_explain_additional_set_context_without_creation_or_execution_claims() {
    let [(before_source, before_rows), (after_source, after_rows)] =
        crate::capture_fixtures::cache_entry_memory::cache_entry_memory_comparison_evidence();
    let before = Fixture::with_sequence(before_source.clone(), before_rows.clone(), 100_201).await;
    let after = Fixture::with_sequence(after_source.clone(), after_rows.clone(), 100_202).await;
    let recovery_reads = (before.recovery_object_reads(), after.recovery_object_reads());
    let previous = before.read_families(FAMILY).await;
    let current = after.read_families(FAMILY).await;
    assert_ne!(previous.range_id(), current.range_id(), "the comparison needs two independent original captures");
    assert!(previous.is_read_complete() && current.is_read_complete());
    let analysis = own_reports::cache_entry_memory::unpacked_with(
        &current,
        ReportCompanions { baseline: Some(&previous), ..Default::default() },
    )
    .unwrap();
    assert_eq!(analysis.context.source, after_source);
    let baseline = analysis.baseline_context.as_ref().unwrap();
    assert_eq!(baseline.source, before_source);
    let comparison = analysis.report.comparison.as_ref().unwrap();
    assert_eq!((comparison.entries_before, comparison.entries_after), (1, 2));
    assert_eq!(comparison.bytes_before, "9007199254740993");
    assert_eq!(comparison.bytes_after, "9007199254872065");
    assert_eq!(comparison.retained_entries.len(), 1);
    assert_eq!(comparison.retained_entries[0].metrics[1].text.as_deref(), Some("2"));
    assert_eq!(comparison.additional_contexts.len(), 1);
    assert!(comparison.additional_contexts[0].explanation.contains("ARITH_ABORT"));
    for (context, capture, rows) in [(&analysis.context, &current, &after_rows), (baseline, &previous, &before_rows)] {
        for row in rows {
            let original = ExportedRecord::new(&context.source, capture.capture(), row.clone()).unwrap();
            assert!(context.records.iter().any(|reference| reference.row == original));
        }
    }
    let report = serde_json::to_string(&analysis.report).unwrap();
    for private in ["SELECT value", "9264", "fix_sql", "causal_share", "severity"] {
        assert!(!report.contains(private), "{private}");
    }
    assert_eq!((before.recovery_object_reads(), after.recovery_object_reads()), recovery_reads);
}

#[tokio::test]
async fn missing_or_unpublished_baseline_body_and_foreign_native_process_never_lend_a_selected_population() {
    for (index, gap) in ["missing", "unpublished", "process", "role"].into_iter().enumerate() {
        let [(mut source, rows), (after_source, after_rows)] =
            crate::capture_fixtures::cache_entry_memory::cache_entry_memory_comparison_evidence();
        if gap == "process" {
            let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition else { panic!() };
            *epoch = Some(digest(b"another-native-process"));
            let SourceObservation::Snapshot {
                header: None,
                scope: Some(culprit_core::facts::EngineFact::Mssql(MssqlFact::CacheEntryMemoryScope { focus, .. })),
                ..
            } = &mut source.observation
            else {
                panic!()
            };
            focus.context.partition = source.partition.clone();
        } else if gap == "role" {
            let SourceObservation::Snapshot {
                header: None,
                scope: Some(culprit_core::facts::EngineFact::Mssql(MssqlFact::CacheEntryMemoryScope { focus, .. })),
                ..
            } = &mut source.observation
            else {
                panic!()
            };
            focus.context.database_writable = None;
        }
        let sequence = 100_210 + index as u64 * 2;
        let before = Fixture::with_sequence(source, rows, sequence).await;
        if gap == "missing" {
            before.remove_first_row(TelemetryStream::OperationalSamples);
        } else if gap == "unpublished" {
            before.unpublish();
        }
        let after = Fixture::with_sequence(after_source, after_rows, sequence + 1).await;
        let recovery_reads = (before.recovery_object_reads(), after.recovery_object_reads());
        let previous = before.read_families(FAMILY).await;
        let current = after.read_families(FAMILY).await;
        let analysis = own_reports::cache_entry_memory::unpacked_with(
            &current,
            ReportCompanions { baseline: Some(&previous), ..Default::default() },
        )
        .unwrap();
        assert!(analysis.report.comparison.is_none(), "{gap}");
        assert_eq!(analysis.report.entries.len(), 2, "{gap}: retain current positive entry facts");
        assert!(analysis.baseline_context.is_some());
        assert_eq!(
            (before.recovery_object_reads(), after.recovery_object_reads()),
            recovery_reads,
            "{gap}: no implicit recovery"
        );
    }
}

#[tokio::test]
async fn publishing_one_cache_capture_to_two_destinations_cannot_create_a_second_baseline() {
    use crate::capture_fixtures::ReadOnlyFixture;
    let [_, (source, rows)] = crate::capture_fixtures::cache_entry_memory::cache_entry_memory_comparison_evidence();
    let sequence = 100_241;
    let store = Fixture::with_sequence(source.clone(), rows.clone(), sequence).await;
    let current = store.read_families(FAMILY).await;
    let mirror = ReadOnlyFixture::capture_selected(source, rows, sequence, "2020-01-01T12:00:00Z", FAMILY).await;
    assert_ne!(current.range_id(), mirror.range_id());
    assert_eq!(current.capture(), mirror.capture());
    assert_eq!(current.source(), mirror.source());
    assert!(own_reports::cache_entry_memory::unpacked(&current).is_ok());
    assert!(own_reports::cache_entry_memory::unpacked(&mirror).is_ok());
    assert_eq!(
        own_reports::cache_entry_memory::unpacked_with(
            &current,
            ReportCompanions { baseline: Some(&mirror), ..Default::default() }
        )
        .err()
        .and_then(|error| error.detail),
        Some(ErrorDetail::Delivery(DeliveryProblem::InvalidContract))
    );
}

#[tokio::test]
async fn a_baseline_is_explicit_distinct_and_of_the_original_cache_entry_dataset() {
    let [_, (source, rows)] = crate::capture_fixtures::cache_entry_memory::cache_entry_memory_comparison_evidence();
    let fixture = Fixture::new(source, rows).await;
    let current = fixture.read_families(FAMILY).await;
    let ordinary = own_reports::cache_entry_memory::unpacked(&current).unwrap();
    assert!(ordinary.report.comparison.is_none());
    assert_eq!(
        own_reports::cache_entry_memory::unpacked_with(
            &current,
            ReportCompanions { baseline: Some(&current), ..Default::default() }
        )
        .unwrap_err()
        .detail,
        Some(ErrorDetail::Delivery(DeliveryProblem::InvalidContract))
    );
    let (source, rows) = crate::capture_fixtures::statement_grants::statement_grant_evidence(
        crate::capture_fixtures::statement_grants::StatementGrantCase::Complete,
    );
    let unrelated = Fixture::with_sequence(source, rows, 100_230).await;
    let baseline = unrelated.read_families(FAMILY).await;
    assert_eq!(
        own_reports::cache_entry_memory::unpacked_with(
            &current,
            ReportCompanions { baseline: Some(&baseline), ..Default::default() }
        )
        .unwrap_err()
        .detail,
        Some(ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema))
    );
}
