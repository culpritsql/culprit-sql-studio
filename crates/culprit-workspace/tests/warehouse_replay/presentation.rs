//! Every declared analysis must admit the same originals for both representations.
use super::*;
use crate::{capture_fixtures::ReadOnlyFixture, fuzz::disclosure_probe::OriginalDigests};
use culprit_core::telemetry::TelemetryRecord;
use culprit_model::{ErrorDetail, Result, Roster, error_detail::DeliveryProblem};
use culprit_protocol::{query_definitions::NativeDefinitionIdentity, saved_report::Archive};
use culprit_workspace::{
    evidence::{
        Analysis, archive_analyses,
        capture::{CompanionReadPlan, ReadCaptures, ReadPlan},
    },
    presentation::archive::{EvidencePresenter, present_captures, present_source_overhead},
};
mod originals;

enum Output {
    Human(String),
    Structured(Value),
    Forbidden,
}

impl EvidencePresenter for Output {
    fn emit(&mut self, value: &impl serde::Serialize, human: impl FnOnce() -> String) -> Result<()> {
        self.emit_projected(|| Ok(serde_json::to_value(value).unwrap()), human)
    }

    fn emit_projected(
        &mut self,
        project: impl FnOnce() -> Result<Value>,
        human: impl FnOnce() -> String,
    ) -> Result<()> {
        match self {
            Self::Human(text) => *text = human(),
            Self::Structured(value) => *value = project()?,
            Self::Forbidden => panic!("a rejected selection reached the presenter"),
        }
        Ok(())
    }
}

fn assert_representations(
    analysis: Analysis,
    range: &str,
    originals: &OriginalDigests,
    render: impl Fn(&mut Output) -> Result<bool>,
) {
    let mut human = Output::Human(String::new());
    let mut structured = Output::Structured(Value::Null);
    let complete = render(&mut human).unwrap_or_else(|error| panic!("{analysis:?} text failed {error:?}"));
    let json_complete = render(&mut structured).unwrap_or_else(|error| panic!("{analysis:?} JSON failed {error:?}"));
    assert_eq!(complete, json_complete, "{analysis:?}");
    let (Output::Human(text), Output::Structured(value)) = (human, structured) else { unreachable!() };
    assert!(!text.is_empty() && value.is_object(), "{analysis:?}");
    assert_eq!(originals.shown_in(&text), None, "{analysis:?} text");
    assert_eq!(originals.shown_in(&value.to_string()), None, "{analysis:?} JSON");
    if let Some(selected) =
        value.pointer("/context/range_id").or_else(|| value.pointer("/maintenance_context/range_id"))
    {
        assert_eq!(selected, range, "{analysis:?}");
    }
    let report = value.get("report").unwrap_or(&value);
    if let Some(summary) = report["summary"].as_str() {
        assert!(text.contains(summary), "{analysis:?} omitted the structured summary");
    }
    let saved = culprit_core::EngineReportKind::all().filter_map(|kind| Some(kind.saved()?.archive));
    if let Some(archive) = saved.into_iter().find(|archive| archive.name() == Some(analysis.name())) {
        // A masked report must not carry the rows that it hides something of.
        let rows = value.pointer("/context/records").is_some_and(|rows| !rows.as_array().unwrap().is_empty());
        assert_eq!(rows, matches!(archive, Archive::Original(_)), "{analysis:?}");
    }
    if ["change-feed", "cdc"].contains(&analysis.name()) {
        let bounds = &report["original_read_bounds"];
        for field in [&report["title"], &report["summary"], &bounds["from"], &bounds["until"]] {
            assert!(text.contains(field.as_str().unwrap()), "{analysis:?} omitted {field}");
        }
        assert_eq!(report["historical_context"], true);
    }
}

/// What nobody without the originals may get: the digests of the capture, of each row and of what the rows refer to. The
/// row of a saved statement or plan has the ID of its definition, and an answer names the statement by it.
fn originals_of(capture: &EvidenceCapture, mut originals: OriginalDigests) -> OriginalDigests {
    for row in capture.records() {
        let stored = serde_json::to_vec(row.row()).unwrap();
        assert_eq!(culprit_model::plan::digest(&stored), row.native_payload_sha256(), "its content gives its digest");
        originals = originals.of(&stored);
    }
    originals = originals.withheld_in(capture);
    for row in capture.records() {
        let (shown, of_its_names) = match &row.row().record {
            TelemetryRecord::QueryDefinition(saved) => (&saved.id, saved.identity.definition_id(capture.source())),
            TelemetryRecord::PlanDefinition(saved) => (&saved.id, saved.identity.definition_id(capture.source())),
            _ => continue,
        };
        assert_eq!(*shown, of_its_names.unwrap(), "the server's own IDs give it, and no text");
        originals = originals.but_not(shown);
    }
    originals
}

fn reader(fixture: &ReadOnlyFixture, roster: Roster) -> EvidenceService {
    let transport = fixture.transport();
    EvidenceService::from_test_reader(
        Arc::new(roster),
        fixture.contract.clone(),
        transport.clone(),
        EvidenceReader::new(fixture.store.clone(), Arc::new(ProjectionIndexes::new(transport))),
    )
}

#[tokio::test]
async fn every_archive_route_qualifies_its_originals_before_choosing_an_output() {
    for &analysis in archive_analyses() {
        let ((source, rows), blocking) = originals::originals(analysis);
        let fixture =
            ReadOnlyFixture::capture_at(source, rows, 801, "2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z").await;
        let range = &fixture.manifest.range_id;
        let admitted = reader(&fixture, culprit_portable_roster::builtin_roster());
        let excluded = reader(&fixture, culprit_portable_roster::builtin_subset(&[]).unwrap());
        if analysis == Analysis::SourceOverhead {
            let token = CancellationToken::new();
            let mut session = admitted.session(EvidenceReadBudget::default(), &token).unwrap();
            let metadata = session.read_metadata(range).await.unwrap();
            assert!(present_source_overhead(&metadata, excluded.roster(), &mut Output::Forbidden).is_err());
            let originals = OriginalDigests::default()
                .known(metadata.capture_manifest_sha256())
                .known(metadata.recovery_manifest_sha256());
            assert_representations(analysis, range, &originals, |out| {
                present_source_overhead(&metadata, admitted.roster(), out)
            });
            continue;
        }
        let blocking = match blocking {
            Some((source, rows)) => Some(
                ReadOnlyFixture::capture_selected(
                    source,
                    rows,
                    802,
                    "2020-01-01T12:00:02Z",
                    &[EvidenceFamily::ActivityObservations],
                )
                .await,
            ),
            None => None,
        };
        let requested = CompanionReadPlan {
            blocking: blocking.as_ref().map(|capture| capture.range_id().to_owned()),
            ..Default::default()
        };
        let plan = analysis.plan(range, None, requested).unwrap();
        // A preview can omit the native rows of a plan. Exercise both presenters with the full original.
        let budget = EvidenceReadBudget { recovery_payloads: Some(Default::default()), ..Default::default() };
        let capture = fixture.read_selected(&plan.families, budget).await;
        assert!(capture.is_read_complete(), "{analysis:?} missing original rows: {:?}", capture.gaps());
        let inputs = || ReadCaptures {
            capture: capture.clone(),
            activity: None,
            baseline: None,
            blocking: blocking.clone(),
            definitions: None,
        };
        let mut wrong = inputs();
        wrong.blocking = if blocking.is_some() { None } else { Some(capture.clone()) };
        let refusal = present_captures(&admitted, &plan, wrong, &mut Output::Forbidden).unwrap_err();
        assert_eq!(refusal.detail, Some(ErrorDetail::Delivery(DeliveryProblem::InvalidContract)), "{analysis:?}");
        assert!(present_captures(&excluded, &plan, inputs(), &mut Output::Forbidden).is_err(), "{analysis:?}");
        let mut originals = originals_of(&capture, OriginalDigests::default());
        if let Some(blocking) = &blocking {
            originals = originals_of(blocking, originals);
        }
        assert_representations(analysis, range, &originals, |out| present_captures(&admitted, &plan, inputs(), out));
        let ReadPlan { families, .. } = plan;
        let rows = ReadPlan { families, analysis: None, population: None, companions: CompanionReadPlan::default() };
        let mut read = Output::Structured(Value::Null);
        present_captures(&admitted, &rows, ReadCaptures { blocking: None, ..inputs() }, &mut read).unwrap();
        let Output::Structured(read) = read else { unreachable!() };
        assert_eq!(read["records"].as_array().unwrap().len(), capture.records().len(), "{analysis:?}");
        assert_eq!(originals.shown_in(&read.to_string()), None, "the rows of {analysis:?}");
    }
}
