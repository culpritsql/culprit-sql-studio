use super::*;
use crate::{IntervalRecording, QueryHistoryPopulationBinding, QueryIdGeneration};
use culprit_model::{
    CaptureIdentity, Counter, NativeIdentity, TelemetryInterval, message,
    runtime_measurement::{NativeMeasurementKey, StatementReferences},
};

const COUNTING: EngineId = EngineId::from_static("counting");
const OTHER: EngineId = EngineId::from_static("other");

/// An engine whose server counts these pages. A summary is valid from one page on.
struct Counting;

struct Pages(u64);

impl RuntimePageStatistics for Pages {
    fn is_valid(&self) -> bool {
        true
    }
}

impl OwnRemoteReads for Counting {
    const ENGINE: Option<EngineId> = Some(COUNTING);
    const PROPERTY: &'static str = "remote_pages";

    type Statistics = Pages;
    type Summary = u64;
    type RequestExplanation = u64;

    fn knows(history: &QueryHistoryDescription) -> bool {
        history.native_properties.get(Self::PROPERTY).is_none_or(|said| said == "counted")
    }

    fn fits(row: &RuntimeMeasurement<Pages>, history: Option<&QueryHistoryDescription>) -> bool {
        let counted = history.is_some_and(|history| history.native_properties.contains_key(Self::PROPERTY));
        history.is_none_or(Self::knows) && counted == row.page_server_reads.is_some()
    }

    fn summary<Row>(rows: &[RuntimeRow<'_, Row, Pages>], _: &mut Vec<CollectedAnalysisLimitation>) -> Option<Box<u64>> {
        rows.iter()
            .map(|(_, row)| row.page_server_reads.as_deref().map(|pages| pages.0))
            .sum::<Option<u64>>()
            .map(Box::new)
    }

    fn share(summary: &mut u64) -> bool {
        *summary > 0
    }

    fn withheld(_: &Self::Summary) -> SharingGap {
        SharingGap { source: "counting-history", reason: message!("collection.invalid_source") }
    }

    fn explain_request(pages: &str) -> culprit_model::Result<u64> {
        pages.parse().map_err(|_| culprit_model::error::Error::invalid(culprit_model::t!("collection.invalid_source")))
    }
}

fn history(said: Option<&str>) -> QueryHistoryDescription {
    QueryHistoryDescription {
        recording: IntervalRecording::Throughout,
        query_ids: QueryIdGeneration::InTarget,
        acquisition_owner: None,
        population_binding: QueryHistoryPopulationBinding::Unknown,
        population_catalog: None,
        interval: TelemetryInterval {
            native_id: "interval".into(),
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T07:00:00Z".into(),
        },
        waits: None,
        unlisted: vec![],
        dimensions: Default::default(),
        native_properties: said.map(|said| (Counting::PROPERTY.into(), said.into())).into_iter().collect(),
    }
}

fn row(pages: Option<u64>) -> RuntimeMeasurement<Pages> {
    measurement(pages.map(Pages))
}

fn measurement<T: RuntimePageStatistics>(pages: Option<T>) -> RuntimeMeasurement<T> {
    RuntimeMeasurement {
        key: NativeMeasurementKey {
            native: NativeIdentity::new("row"),
            references: StatementReferences::default(),
            cohort: None,
        },
        executions: Counter::new(1),
        metrics: Vec::new(),
        page_server_reads: pages.map(Box::new),
        is_forced: None,
        first_execution_at: None,
        last_execution_at: None,
    }
}

#[test]
fn omitting_the_owner_admits_ordinary_history_but_rejects_claims_about_remote_reads() {
    use culprit_model::workload::NoRemoteReads;

    let row = measurement::<NoRemoteReads>(None);
    let mut capture = history(None);
    assert!(NoRemoteReads::fits(&row, None));
    assert!(NoRemoteReads::fits(&row, Some(&capture)));
    assert!(admits_history::<NoRemoteReads>(&COUNTING, &capture));
    assert!(admits_row::<NoRemoteReads>(&COUNTING, &row, Some(&capture)));
    capture.native_properties.insert(PAGE_READS_PROPERTY.into(), "counted".into());
    assert!(!NoRemoteReads::fits(&row, Some(&capture)));
    assert!(!admits_history::<NoRemoteReads>(&COUNTING, &capture));
    assert!(!admits_row::<NoRemoteReads>(&COUNTING, &row, Some(&capture)));
    assert!(explain_request::<NoRemoteReads>(&COUNTING, "1").is_err());
}

#[test]
fn only_the_engine_that_counts_may_have_counts_or_speak_of_them() {
    for (engine, said, pages, history_fits, row_fits) in [
        (&COUNTING, Some("counted"), Some(3), true, true),
        (&COUNTING, Some("counted"), None, true, false),
        (&COUNTING, Some("in a form that nobody knows"), Some(3), false, false),
        (&COUNTING, None, None, true, true),
        (&COUNTING, None, Some(3), true, false),
        (&OTHER, None, None, true, true),
        (&OTHER, None, Some(3), true, false),
        (&OTHER, Some("counted"), None, false, false),
        (&OTHER, Some("counted"), Some(3), false, false),
    ] {
        let (history, row) = (history(said), row(pages));
        assert_eq!(admits_history::<Counting>(engine, &history), history_fits, "{engine:?} {said:?}");
        assert_eq!(admits_row::<Counting>(engine, &row, Some(&history)), row_fits, "{engine:?} {said:?} {pages:?}");
    }
    assert!(admits_row::<Counting>(&OTHER, &row(None), None));
    assert!(!admits_row::<Counting>(&OTHER, &row(Some(3)), None));
}

#[test]
fn a_shared_copy_shows_the_counts_of_their_own_engine_and_only_if_they_are_valid() {
    assert!(share::<Counting>(&COUNTING, &mut 3).is_ok());
    for (engine, mut pages) in [(&COUNTING, 0), (&OTHER, 3)] {
        assert_eq!(share::<Counting>(engine, &mut pages).unwrap_err().source, "counting-history");
    }
}

#[test]
fn nobody_sums_up_the_counts_of_an_engine_that_has_none() {
    let exported = ExportedRecord {
        format_version: 1,
        representation_version: 1,
        capture: CaptureIdentity { observation_id: "a".repeat(32), revision: None },
        batch_id: "b".repeat(32),
        record_id: None,
        record: (),
    };
    let measured = row(Some(3));
    let rows = [(&exported, &measured)];
    assert_eq!(summarizer::<Counting, ()>(&COUNTING)(&rows, &mut Vec::new()).as_deref(), Some(&3));
    assert_eq!(summarizer::<Counting, ()>(&OTHER)(&rows, &mut Vec::new()), None);
    assert_eq!(explain_request::<Counting>(&COUNTING, "7").unwrap(), 7);
    assert!(explain_request::<Counting>(&OTHER, "7").is_err());
}
