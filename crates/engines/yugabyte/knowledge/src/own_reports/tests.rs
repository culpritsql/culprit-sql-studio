use super::*;
use crate::{evidence::ysql_operational_source, operational::saved_node};
use culprit_check_kit::own_reports::{OwnReport, Said};
use culprit_model::{
    CaptureIdentity, DatabaseIdentity, MeasurementScope, NativeIdentity, Roster, SectionProvenance, SourceContinuity,
    SourceFailure, StateSourceCoverage, UtcInstant,
    error::ErrorCode,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
};
use culprit_protocol::{
    DiagnosticCaptureRef, NativeReadContext, ObservedSample, ObservedSourceId, SourcePartition,
    own_rows::SharedBody,
    saved_report::{Kept, ReadBody, ReadRow, SavedRead},
};

type Fact = YugabyteFact<()>;

const NODE: &str = "0123456789abcdef0123456789abcdef";
const AT: [&str; 2] = ["2026-01-02T03:04:00Z", "2026-01-02T03:04:01Z"];

fn row() -> NativeCounterSet {
    let bytes = |key, bytes| {
        let (unit, scope) = (CounterUnit::Bytes, MeasurementScope::Node);
        NativeCounterSample::gauge(key, bytes, unit, scope, YB_SERVERS_METRICS_SOURCE, key)
    };
    NativeCounterSet {
        ratios: vec![],
        ratio_gaps: vec![],
        identity: NativeIdentity::new(NODE).qualified("node", NODE),
        scope: MeasurementScope::Node,
        counters: vec![bytes("host-memory-total", 16 << 30), bytes("host-memory-available", 1 << 30)],
        properties: [("available".to_owned(), "true".to_owned())].into(),
    }
}

/// The report of one capture with these rows.
fn report(rows: &[NativeCounterSet], read: StateSourceCoverage) -> NodeResources {
    let source = ObservedSourceId::new(YB_SERVERS_METRICS_SOURCE);
    let sources = [read];
    let capture = DiagnosticCaptureRef {
        capture: CaptureIdentity { observation_id: "original".into(), revision: None },
        manifest_sha256: "0".repeat(64).into(),
        source_scope_id: "0".repeat(64),
    };
    let rows = rows.iter().map(|row| ReadRow::<Fact> {
        sample: ObservedSample::plain(&source, &row.identity.id, row.scope),
        body: ReadBody::Shared(SharedBody::Counters(row)),
        receipt: None,
    });
    let read = SavedRead {
        context: NativeReadContext {
            target: DatabaseIdentity::server(crate::ID, "shop", "yb.example.test", 5433, None).into(),
            partition: SourcePartition::Target,
            observed_from: AT[0].into(),
            observed_until: AT[1].into(),
            database_writable: None,
        },
        execution: None,
        description: None,
        source: &ysql_operational_source(NODE),
        capture: &capture,
        dataset: DatasetFields::Operational,
        continuity: &SourceContinuity::Unverified,
        scope: None,
        sources: sources.iter().collect(),
        declared: &sources,
        records: sources[0].records,
        rows: rows.collect(),
        kept: Kept::Everything,
    };
    let YugabyteReport::NodeResources(report) = saved(&read).unwrap();
    *report
}

fn redacted() -> SqlDisclosure {
    let roster = Roster::new([&culprit_yugabyte_portable::PROFILE], &[&crate::ID]).unwrap();
    SqlDisclosure::redacted(roster.require(&crate::ID).unwrap())
}

fn headed(report: &NodeResources) -> SectionHeader {
    let origin = SectionProvenance {
        engine: crate::ID,
        scan_id: None,
        database: None,
        taken_at: UtcInstant::parse(AT[1]).unwrap(),
    };
    header(report, DetailSection::new("node_resources", origin, None)).unwrap()
}

#[test]
fn a_saved_capture_shows_its_nodes_as_a_live_scan_does() {
    let report = report(&[row()], StateSourceCoverage::collected(YB_SERVERS_METRICS_SOURCE.into(), 1));
    assert_eq!(report.nodes, [saved_node(&row())]);
    assert_eq!((report.observed_from.as_str(), report.observed_until.as_str()), (AT[0], AT[1]));
    let header = headed(&report);
    assert_eq!(header.sources.len(), 1);
    assert!(header.unavailable_reasons.is_empty(), "{:?}", header.unavailable_reasons);
    let made = YugabyteReport::NodeResources(Box::new(report));
    let Said::Once(text) = made.text() else { panic!("one capture has one text") };
    for part in [NODE, AT[1], "1.0 GB", "16.0 GB"] {
        assert!(text.contains(part), "{part} is missing in {text}");
    }
    let Said::Once(shown) = made.shown(redacted()) else { panic!("one capture has one answer") };
    assert_eq!((&shown["nodes"][0]["node"], &shown["nodes_retained"]), (&json!(NODE), &json!(1)));
}

#[test]
fn a_read_that_was_refused_says_why_and_shows_no_node() {
    let read = StateSourceCoverage {
        state: SourceState::Unavailable,
        complete_scope: false,
        ..StateSourceCoverage::collected(YB_SERVERS_METRICS_SOURCE.into(), 0)
    };
    let failure = SourceFailure::coded(ErrorCode::PermissionDenied, &["yb_db_admin"]);
    let report = report(&[], read.with_failure(Some(failure)));
    assert!(report.nodes.is_empty() && report.partial);
    let [reason] = headed(&report).unavailable_reasons.try_into().unwrap_or_else(|all| panic!("{all:?}"));
    assert!(serde_json::to_string(&reason).unwrap().contains("yb_db_admin"), "{reason:?}");
    assert!(text(&report).contains("yb_db_admin"));
}
