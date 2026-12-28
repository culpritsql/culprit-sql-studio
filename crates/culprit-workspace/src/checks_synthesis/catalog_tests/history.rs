//! Structural events are authorized by the two original captures, never a projected display value.
use super::*;
use crate::capture_fixtures::MssqlFact;
use culprit_core::{Observation, ObservationBody, facts::EngineFact};
use culprit_model::events::{EventAction, EventKind};
use culprit_protocol::saved_catalog::CatalogFamily;

const FIRST: &str = "2020-01-01T10:00:00Z";
const LAST: &str = "2020-01-01T11:00:00Z";

fn analyze(captures: &[&EvidenceCapture]) -> DerivedDiagnosis {
    let inputs: Vec<_> = captures.iter().map(|capture| capture.verified_original().unwrap()).collect();
    let output = policy()
        .analyze_originals(&inputs.iter().collect::<Vec<_>>(), "2020-01-01T12:02:00Z", &display(), vec![])
        .unwrap();
    output.validate().unwrap();
    output
}

fn assert_changed(output: &DerivedDiagnosis, expected: CatalogFamily) {
    let [DerivedChangeEvaluation::Catalog { family, previous_input, current_input, observed_after, observed_until }] =
        output.description.change_evaluations.as_slice()
    else {
        panic!("expected one catalog evaluation")
    };
    assert_eq!((*family, *previous_input, *current_input), (expected, 1, 0));
    let [row] = output.changes.as_slice() else { panic!("expected one changed object") };
    assert_eq!(row.change.source, EventSource::Scans);
    assert_eq!(row.change.kind, expected.kind());
    assert_eq!(row.change.action, Some(EventAction::Changed));
    assert_eq!(row.change.after.as_ref(), Some(observed_after));
    assert_eq!(row.change.at, *observed_until);
    assert_eq!(row.inputs.len(), 2);
    assert!(row.inputs[0].belongs_to(&output.description.inputs[1].capture));
    assert!(row.inputs[1].belongs_to(&output.description.inputs[0].capture));
    assert!(row.change.title.source().is_some());
}

#[tokio::test]
async fn a_changed_index_has_exact_receipts_and_no_repeat_from_companion_reads() {
    let base = query().await;
    let anchor = base.verified_original().unwrap();
    let before = index(&anchor, FIRST, 31, false, false).await;
    let after = index(&anchor, LAST, 32, true, false).await;
    let mut output = analyze(&[&after, &before]);
    assert_changed(&output, CatalogFamily::Indexes);
    let row = &mut output.changes[0];
    assert!(!serde_json::to_string(row).unwrap().contains("catalog-canary"));
    row.inputs.reverse();
    assert!(!row.fits_description(&output.description));
    row.inputs.reverse();
    row.change.object = Some("unrelated".to_owned());
    assert!(!row.fits_description(&output.description));
    let report = analyze(&[&base, &before, &after]);
    assert!(report.changes.is_empty());
    assert!(report.description.change_evaluations.is_empty());
}

#[tokio::test]
async fn neither_missing_filter_text_nor_an_incomplete_predecessor_proves_a_change() {
    let base = query().await;
    let anchor = base.verified_original().unwrap();
    let before = index(&anchor, FIRST, 41, false, true).await;
    let after = index(&anchor, LAST, 42, true, false).await;
    assert!(analyze(&[&after, &before]).changes.is_empty());
    let first = table(&anchor, FIRST, 43, false).await;
    let partial = table(&anchor, "2020-01-01T10:30:00Z", 44, true).await;
    let current = table(&anchor, LAST, 45, false).await;
    let complete = analyze(&[&current, &first]);
    assert_eq!(complete.description.change_evaluations.len(), 1);
    assert!(complete.changes.is_empty());
    let output = analyze(&[&current, &first, &partial]);
    assert!(output.description.change_evaluations.is_empty());
    assert!(output.changes.is_empty());
    assert!(output.description.context_issues.contains(&DerivedContextIssue::PartialCatalog));
}

#[tokio::test]
async fn a_changed_column_binds_object_definitions() {
    let base = query().await;
    let anchor = base.verified_original().unwrap();
    let before = columns(&anchor, FIRST, 51).await;
    let (source, mut rows) = column_rows(&anchor, LAST);
    let TelemetryRecord::ObjectDefinition(record) = &mut rows[0] else { panic!() };
    let ObjectDefinitionFact::Engine(EngineFact::Mssql(MssqlFact::MssqlColumn(column))) = &mut record.fact else {
        panic!()
    };
    column.nullable = !column.nullable;
    *record =
        ObjectDefinitionRecord::new(culprit_model::coverage::sources::COLUMNS.into(), record.fact.clone()).unwrap();
    let after = capture(source, rows, 52, LAST, EvidenceFamily::ObjectDefinitions).await;
    let report = analyze(&[&after, &before]);
    assert_changed(&report, CatalogFamily::Columns);
    assert_eq!(report.changes[0].change.object.as_deref(), Some("status"));
}

#[tokio::test]
async fn a_statistic_refresh_uses_scan_bounds_and_does_not_identify_the_actor() {
    let base = query().await;
    let anchor = base.verified_original().unwrap();
    let before = statistics(&anchor, FIRST, 61).await;
    for (stamp, refreshed) in
        [("2020-01-01T10:23:00.123", true), ("2020-01-01T09:00:00.003000", false), ("2020-01-01T08:00:00.003", false)]
    {
        let (source, mut rows) = statistics_rows(&anchor, LAST);
        let TelemetryRecord::Operational(Observation {
            body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlStatistics(s))),
            ..
        }) = &mut rows[0]
        else {
            panic!()
        };
        s.last_updated_without_offset = Some(stamp.into());
        let after = capture(source, rows, 62, LAST, EvidenceFamily::OperationalSamples).await;
        let output = analyze(&[&after, &before]);
        if refreshed {
            assert_changed(&output, CatalogFamily::Statistics);
            let event = &output.changes[0].change;
            assert_eq!(event.kind, EventKind::Statistics);
            assert!(event.minor && event.by.is_none());
            assert!(!event.at.contains("10:23"));
        } else {
            assert!(output.changes.is_empty());
        }
    }
}

async fn tables(anchor: &NativeProjection<'_>, at: &str, sequence: u64, extra: bool) -> EvidenceCapture {
    let (_, mut rows) = table_rows(anchor, at, false);
    if extra {
        let mut table = native_table();
        table.name = "order.lines".into();
        table.identity.object_id += 1;
        rows.push(TelemetryRecord::Operational(Observation::sample(
            culprit_model::coverage::sources::TABLES,
            table.identity.key().unwrap(),
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlTable(Box::new(table)))),
        )));
    }
    let source =
        source(anchor, SnapshotDataset::Tables, culprit_model::coverage::sources::TABLES, at, rows.len(), false);
    capture(source, rows, sequence, at, EvidenceFamily::OperationalSamples).await
}

#[tokio::test]
async fn only_the_present_side_supplies_the_row_for_a_table_appearing_or_disappearing() {
    let base = query().await;
    let anchor = base.verified_original().unwrap();
    for added in [true, false] {
        let before = tables(&anchor, FIRST, 71, !added).await;
        let after = tables(&anchor, LAST, 72, added).await;
        let output = analyze(&[&after, &before]);
        let [row] = output.changes.as_slice() else { panic!("expected one table change") };
        assert_eq!(row.change.action, Some(if added { EventAction::Created } else { EventAction::Dropped }));
        assert_eq!(row.change.table.as_ref().unwrap().name, "order.lines");
        assert!(row.change.object.is_none());
        assert_eq!(row.inputs.len(), 1);
        assert!(row.inputs[0].belongs_to(&output.description.inputs[usize::from(!added)].capture));
    }
}

#[cfg(feature = "collector")]
#[tokio::test(start_paused = true)]
async fn the_writer_seals_index_changes_against_their_original_captures_without_reading_the_database() {
    use culprit_model::limits::OperationGuard;
    use culprit_native_collector::collector::{
        analytical::test_support::LocalCaptureFixture, synthesis::SynthesisRequest,
    };
    let base = query().await;
    let anchor = base.verified_original().unwrap();
    let (source, rows) = index_rows(&anchor, FIRST, false, false);
    let mut fixture = Box::pin(LocalCaptureFixture::snapshot(source, rows)).await;
    let before = fixture.original_reference();
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    let (source, rows) = index_rows(&anchor, LAST, true, false);
    let after = Box::pin(fixture.append_original(source, rows)).await;
    let guard = OperationGuard::until_dropped();
    let outbox = fixture.outbox.as_mut().unwrap();
    let reference = outbox
        .delivery()
        .synthesize(
            SynthesisRequest { primary: after.clone(), context: vec![before.clone()], budget: Default::default() },
            guard.handle(),
            (),
            Arc::new(policy()),
        )
        .await
        .unwrap();
    let sealed = outbox.verify(&reference.capture.observation_id).await.unwrap();
    assert_eq!(sealed.source_queries, 0);
    let SourceObservation::DerivedDiagnosis(header) = &sealed.description.as_ref().unwrap().observation else {
        panic!("expected a sealed diagnosis")
    };
    let [DerivedChangeEvaluation::Catalog { family: CatalogFamily::Indexes, previous_input, current_input, .. }] =
        header.change_evaluations.as_slice()
    else {
        panic!("expected one index comparison")
    };
    assert_eq!(header.inputs[usize::from(*previous_input)].capture, before);
    assert_eq!(header.inputs[usize::from(*current_input)].capture, after);
    assert_eq!(header.counts.changes, 1);
    assert!(sealed.files.iter().any(|file| file.stream == TelemetryStream::DerivedChanges && file.rows == 1));
}
