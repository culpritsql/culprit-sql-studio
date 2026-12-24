//! Every declared analysis must admit the same originals for both representations.
use super::*;
use crate::capture_fixtures::ReadOnlyFixture;
use culprit_model::{ErrorDetail, Result, Roster, error_detail::DeliveryProblem};
use culprit_mssql::labelled::{Archive, labelled};
use culprit_mssql_portable::capture::LabelledSection;
use culprit_workspace::{
    evidence::{
        Analysis, archive_analyses,
        capture::{CompanionReadPlan, ReadCaptures},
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

fn assert_representations(analysis: Analysis, range: &str, render: impl Fn(&mut Output) -> Result<bool>) {
    let mut human = Output::Human(String::new());
    let mut structured = Output::Structured(Value::Null);
    let complete = render(&mut human).unwrap_or_else(|error| panic!("{analysis:?} text failed {error:?}"));
    let json_complete = render(&mut structured).unwrap_or_else(|error| panic!("{analysis:?} JSON failed {error:?}"));
    assert_eq!(complete, json_complete, "{analysis:?}");
    let (Output::Human(text), Output::Structured(value)) = (human, structured) else { unreachable!() };
    assert!(!text.is_empty() && value.is_object(), "{analysis:?}");
    if let Some(selected) =
        value.pointer("/context/range_id").or_else(|| value.pointer("/maintenance_context/range_id"))
    {
        assert_eq!(selected, range, "{analysis:?}");
    }
    let report = value.get("report").unwrap_or(&value);
    if let Some(summary) = report["summary"].as_str() {
        assert!(text.contains(summary), "{analysis:?} omitted the structured summary");
    }
    if let Analysis::Section(section) = analysis {
        let owner = LabelledSection::ALL.iter().map(|&section| labelled(section));
        let archive = owner.map(|owner| owner.archive).find(|archive| archive.name() == Some(section.name));
        // A masked section must not carry the rows that it hides something of.
        let rows = value.pointer("/context/records").is_some_and(|rows| !rows.as_array().unwrap().is_empty());
        assert_eq!(rows, matches!(archive, Some(Archive::Original(_))), "{analysis:?}");
    }
    if matches!(analysis, Analysis::ChangeFeed | Analysis::Cdc) {
        let bounds = &report["original_read_bounds"];
        for field in [&report["title"], &report["summary"], &bounds["from"], &bounds["until"]] {
            assert!(text.contains(field.as_str().unwrap()), "{analysis:?} omitted {field}");
        }
        assert_eq!(report["historical_context"], true);
    }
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
            assert_representations(analysis, range, |out| present_source_overhead(&metadata, admitted.roster(), out));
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
        let capture = fixture.read_selected(&plan.families, EvidenceReadBudget::default()).await;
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
        assert_representations(analysis, range, |out| present_captures(&admitted, &plan, inputs(), out));
    }
}
