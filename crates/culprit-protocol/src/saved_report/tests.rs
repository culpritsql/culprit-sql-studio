//! An engine that doesn't exist, in a host with a second one: gauges along a river, and wells.

use super::*;
use crate::{
    DiagnosticCaptureRef, ObservedSample, ObservedSourceId, SourcePartition, StateSnapshotDescription,
    own_rows::{
        EngineRow, HostRow, KeptFact, Lends, MemberReads, SharedBody, StoredRow,
        test_support::{SavedRead as SavedCapture, SavedRow},
    },
    own_scan::{self, ScanFacts},
};
use culprit_model::{
    CaptureIdentity, DatabaseIdentity, ErrorCode, ErrorDetail, MeasurementScope, NativeIdentity,
    SharedResourceIdentity, SourceContinuity, SourceState, StateSourceCoverage, native_counters::NativeCounterSet,
};
use serde_json::json;
use std::{convert::Infallible, sync::LazyLock};

mod companions;
mod history;
mod query_history;

const RIVER: EngineId = EngineId::from_static("river");
const WELL: EngineId = EngineId::from_static("well");

#[derive(Clone, Copy, Debug, PartialEq)]
enum RiverDataset {
    Gauges,
    Locks,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum HostDataset {
    River(RiverDataset),
}

impl From<RiverDataset> for HostDataset {
    fn from(own: RiverDataset) -> Self {
        Self::River(own)
    }
}

#[derive(Debug, PartialEq)]
enum RiverFact {
    Level(u32),
    /// What a read of the whole river records about itself.
    Basin(&'static str),
}

enum HostFact {
    River(RiverFact),
    Well,
}

fn river(fact: &HostFact) -> Option<&RiverFact> {
    if let HostFact::River(own) = fact { Some(own) } else { None }
}

impl FactOwner for RiverFact {
    type Dataset = RiverDataset;
    type Question = Infallible;
    const MEMBER_READS: Option<MemberReads<RiverDataset>> = None;
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum RiverReport {
    Flood,
    Basin,
    /// Only what the lower gauges say about the river.
    Mouth,
}

const FLOOD: DatasetFields<RiverDataset> = DatasetFields::Native(RiverDataset::Gauges);
const LOCKS: DatasetFields<RiverDataset> = DatasetFields::Native(RiverDataset::Locks);

static DAMS: LazyLock<MemoryParticipantsReport> = LazyLock::new(|| MemoryParticipantsReport {
    source_state: None,
    source_reason: None,
    title: "Dams".into(),
    summary: "Two dams hold water back".into(),
    limitations: vec![],
    entries: vec![],
    admission_resources: vec![],
});

/// The level of each gauge, and how each source ended.
type Made = (RiverReport, Vec<String>, Vec<SourceState>);

fn levels(read: &OwnRead<'_, RiverFact>) -> Result<Vec<String>> {
    read.rows
        .iter()
        .map(|row| match row.own()? {
            RiverFact::Level(level) => Ok(format!("{} {level}", row.sample.key)),
            RiverFact::Basin(_) => Err(DeliveryProblem::Integrity.error()),
        })
        .collect()
}

impl SavedReports for RiverFact {
    type Kind = RiverReport;
    type Report = Made;
    type Read = u32;
    type SettingRead = ();
    type Source = SavedCapture<HostDataset>;
    type Request = ();
    const SAVED: &'static [SavedReportDecl<Self>] = &[
        SavedReportDecl {
            kind: RiverReport::Flood,
            datasets: &[FLOOD],
            place: ReportPlace::Database,
            sources: ReadSources::One,
            archive: Archive::Masked("flood"),
            related: Some(WarehousePrimary::CacheEntryMemory),
            attach_option: None,
            local: Some(LocalReport {
                without_query_grant: WithoutQueryGrant::Refused,
                json: |report, rows, _| {
                    let RiverFact::Level(level) = rows.fact("north")? else {
                        return Err(DeliveryProblem::Integrity.error());
                    };
                    let river = match rows.scope()? {
                        Some(RiverFact::Basin(river)) => Some(river),
                        _ => None,
                    };
                    let row = rows.reference("north");
                    Ok(json!({ "gauges": report.1.len(), "north": level, "row": row, "river": river }))
                },
            }),
            window: None,
            explain: SavedExplain::WithCompanions(|read, companions| {
                let mut entries = levels(&read.without_description())?;
                if !entries.is_empty()
                    && let Some(baseline) = companions.baseline()?
                {
                    entries.extend(
                        levels(&baseline.without_description())?.into_iter().map(|entry| format!("before {entry}")),
                    );
                }
                Ok((RiverReport::Flood, entries, vec![read.only_outcome()?.state]))
            }),
        },
        SavedReportDecl {
            kind: RiverReport::Basin,
            datasets: &[LOCKS, DatasetFields::Operational, DatasetFields::Settings],
            place: ReportPlace::Shared(&[SharedResourceKind::Instance]),
            sources: ReadSources::All,
            archive: Archive::NoRoute,
            related: None,
            attach_option: None,
            local: None,
            window: Some(WindowPart::Memory(WindowMemory {
                kind: WindowMemoryGrantKind::SessionMemory,
                participants: |made| (made.0 == RiverReport::Basin).then(|| &*DAMS),
            })),
            explain: SavedExplain::Plain(|read| {
                let Some(RiverFact::Basin(name)) = read.scope else {
                    return Err(DeliveryProblem::UnsupportedSchema.error());
                };
                let named = std::iter::once((*name).to_owned()).chain(levels(read)?).collect();
                Ok((RiverReport::Basin, named, read.outcomes()?.into_iter().map(|source| source.state).collect()))
            }),
        },
        SavedReportDecl {
            kind: RiverReport::Mouth,
            datasets: &[LOCKS],
            place: ReportPlace::DatabaseOr(&[SharedResourceKind::Instance]),
            sources: ReadSources::Only(&["lower"]),
            archive: Archive::NoRoute,
            // A plain report cannot support this role even if the declaration mistakenly names it.
            related: Some(WarehousePrimary::CachedStatements),
            attach_option: None,
            local: None,
            window: Some(WindowPart::Listed),
            explain: SavedExplain::Plain(|read| {
                // What the read recorded about itself has to fit all of its sources.
                if !read.header().is_valid() || read.header().sources.len() != 2 {
                    return Err(DeliveryProblem::Integrity.error());
                }
                Ok((RiverReport::Mouth, levels(read)?, vec![read.only_outcome()?.state]))
            }),
        },
    ];

    fn keep<Scan: TakesReads<Self>>(
        kind: RiverReport,
        dataset: DatasetFields<RiverDataset>,
    ) -> Option<Keep<Scan, u32>> {
        match (kind, dataset) {
            (RiverReport::Flood, _) | (RiverReport::Basin, LOCKS) => Some(|scan, level| {
                if !scan.is_about(&database()) || !scan.counters().is_empty() {
                    return Err(DeliveryProblem::Conflict.error());
                }
                scan.add("gauges", MeasurementScope::Database, RiverFact::Level(*level));
                Ok(())
            }),
            (RiverReport::Basin | RiverReport::Mouth, _) => None,
        }
    }

    fn keep_settings<Scan: TakesReads<Self>>(_kind: RiverReport) -> Option<Keep<Scan, ()>> {
        Some(|scan, _| {
            scan.add("settings", MeasurementScope::Database, RiverFact::Basin("upper"));
            Ok(())
        })
    }
}

/// A later scan of one database. It has one fact of each engine.
struct Scan {
    facts: Vec<HostFact>,
    about: CollectionTarget,
    counted: Vec<NativeCounterSet>,
}

impl Scan {
    fn of_the_river(facts: Vec<HostFact>) -> Self {
        Self { facts, about: database(), counted: Vec::new() }
    }
}

impl own_scan::ScanSubject for Scan {
    fn is_about(&self, target: &CollectionTarget) -> bool {
        self.about == *target
    }
}

impl own_scan::ScanMeasures for Scan {
    fn counters(&self) -> &[NativeCounterSet] {
        &self.counted
    }
    fn spaces(&self) -> impl Iterator<Item = &culprit_model::resources::SpaceUsage> {
        std::iter::empty()
    }
}

impl ScanFacts<RiverFact> for Scan {
    fn facts<'a>(&'a self) -> impl Iterator<Item = &'a RiverFact>
    where
        RiverFact: 'a,
    {
        self.facts.iter().filter_map(river)
    }
    fn place(&self, _: own_scan::Place<'_, RiverFact>) -> Result<Option<&RiverFact>> {
        unreachable!("a scan can have several levels")
    }
    fn place_mut(&mut self, _: own_scan::Place<'_, RiverFact>) -> Result<Option<&mut RiverFact>> {
        unreachable!("a scan can have several levels")
    }
    fn fill(&mut self, _: own_scan::Place<'_, RiverFact>, _: Option<RiverFact>) -> Result<()> {
        unreachable!("a scan can have several levels")
    }
    fn add(&mut self, _: &str, _: MeasurementScope, fact: RiverFact) {
        self.facts.push(HostFact::River(fact));
    }
    fn remove(&mut self, _: &dyn Fn(&RiverFact) -> bool) {
        unreachable!("nothing is taken away")
    }
}

type SavedSource = SavedCapture<HostDataset>;
type Reports = Vec<SavedReport<HostFact, RiverReport, HostDataset, Made, SavedSource>>;

fn reports() -> Reports {
    bind_saved_reports(Place::<RiverFact, HostFact, RiverReport, Made> {
        engine: RIVER,
        fact: river,
        kind: |kind| kind,
        report: |made| made,
        own_report: |made| Some(made),
    })
    .collect()
}

fn report(kind: RiverReport) -> SavedReport<HostFact, RiverReport, HostDataset, Made, SavedSource> {
    reports().into_iter().find(|report| report.kind == kind).unwrap()
}

struct Row {
    saved: SavedRow,
    fact: Option<HostFact>,
    counters: Option<NativeCounterSet>,
}

impl Row {
    fn of(source: &str, key: &str, fact: HostFact) -> Self {
        let saved =
            SavedRow { source: source.into(), key: key.into(), scope: MeasurementScope::Database, identity: None };
        Self { saved, fact: Some(fact), counters: None }
    }

    fn level(source: &str, key: &str, level: u32) -> Self {
        Self::of(source, key, HostFact::River(RiverFact::Level(level)))
    }
}

impl StoredRow for Row {
    fn sample(&self) -> ObservedSample<'_> {
        self.saved.sample()
    }
    fn is_valid(&self) -> bool {
        self.saved.is_valid()
    }
    fn shared_body(&self) -> Option<SharedBody<'_>> {
        self.counters.as_ref().map(SharedBody::Counters)
    }
}

struct Capture {
    source: SavedCapture<HostDataset>,
    reference: DiagnosticCaptureRef,
    scope: Option<HostFact>,
    rows: Vec<Row>,
}

impl Capture {
    fn new(target: CollectionTarget, dataset: DatasetFields<RiverDataset>, sources: &[(&str, u32)]) -> Self {
        let sources: Vec<_> =
            sources.iter().map(|&(source, rows)| StateSourceCoverage::observed(source.into(), rows, true)).collect();
        let source = SavedCapture {
            target,
            partition: SourcePartition::Target,
            source: "gauges".into(),
            snapshot: StateSnapshotDescription {
                dataset: dataset.map_native(HostDataset::from),
                observed_from: "2026-01-02T03:04:00Z".into(),
                observed_until: "2026-01-02T03:05:00Z".into(),
                records: sources.iter().map(|source| source.records).sum(),
                sources,
            },
            continuity: SourceContinuity::Unverified,
            bare: false,
        };
        let capture = CaptureIdentity { observation_id: "observed-1".into(), revision: None };
        let reference =
            DiagnosticCaptureRef { capture, manifest_sha256: String::new().into(), source_scope_id: String::new() };
        Self { source, reference, scope: None, rows: vec![] }
    }

    /// Two gauges of one database.
    fn flood() -> Self {
        let rows = vec![Row::level("gauges", "north", 3), Row::level("gauges", "south", 7)];
        Self { rows, ..Self::new(database(), FLOOD, &[("gauges", 2)]) }
    }

    /// Two sources about the whole river.
    fn basin() -> Self {
        let rows = vec![Row::level("upper", "north", 3), Row::level("lower", "south", 7)];
        let scope = Some(HostFact::River(RiverFact::Basin("Danube")));
        Self { rows, scope, ..Self::new(shared(SharedResourceKind::Instance), LOCKS, &[("upper", 1), ("lower", 1)]) }
    }

    fn lend(&self, complete: bool) -> Result<SavedRead<'_, HostFact, HostDataset, SavedSource>> {
        self.lend_sources(None, complete)
    }

    fn lend_sources(
        &self,
        only: Option<&[&str]>,
        complete: bool,
    ) -> Result<SavedRead<'_, HostFact, HostDataset, SavedSource>> {
        let rows = self.rows.iter().map(|row| LentRow::stored(row, row.fact.as_ref()));
        SavedRead::lend(&self.source, &self.reference, self.scope.as_ref(), rows, complete, only)
    }

    fn explain(&self, kind: RiverReport, complete: bool) -> Result<Made> {
        let report = report(kind);
        report.accepts(&self.source.target, &self.source.snapshot)?;
        report.explain(&self.lend_sources(report.only_sources(), complete)?)
    }
}

fn database() -> CollectionTarget {
    database_of(RIVER)
}

fn database_of(engine: EngineId) -> CollectionTarget {
    DatabaseIdentity::server(engine, "orders", "db.invalid", 1000, None).into()
}

fn shared(kind: SharedResourceKind) -> CollectionTarget {
    shared_of(RIVER, kind)
}

fn shared_of(engine: EngineId, kind: SharedResourceKind) -> CollectionTarget {
    CollectionTarget::Shared(SharedResourceIdentity {
        engine,
        kind,
        namespace: NativeIdentity::new("rivers"),
        native: NativeIdentity::new("danube"),
    })
}

fn counted() -> NativeCounterSet {
    NativeCounterSet {
        identity: NativeIdentity::new("south"),
        scope: MeasurementScope::Database,
        counters: vec![],
        ratios: vec![],
        ratio_gaps: vec![],
        properties: Default::default(),
    }
}

#[track_caller]
fn assert_refused<T>(made: Result<T>, problem: DeliveryProblem) {
    let refused = made.err().expect("this capture has to be refused");
    assert_eq!(refused.detail, Some(ErrorDetail::Delivery(problem)));
}

#[test]
fn a_report_gets_the_rows_and_the_source_of_its_capture() {
    let capture = Capture::flood();
    let lent = capture.lend(true).unwrap();
    assert_eq!(lent.source, "gauges");
    assert!(lent.description.is_some());
    let made = capture.explain(RiverReport::Flood, true).unwrap();
    assert_eq!(made, (RiverReport::Flood, vec!["north 3".into(), "south 7".into()], vec![SourceState::Collected]));

    let mut earlier = Capture::flood();
    earlier.rows = vec![Row::level("gauges", "north", 1)];
    earlier.source.snapshot.sources[0].records = 1;
    earlier.source.snapshot.records = 1;
    let companions =
        SavedCompanions { baseline: Some(SavedBaseline::deferred(|| earlier.lend(true))), ..SavedCompanions::none() };
    let with_baseline = report(RiverReport::Flood).explain_with(&lent, &companions).unwrap();
    assert_eq!(with_baseline.1, ["north 3", "south 7", "before north 1"]);
    assert_eq!(report(RiverReport::Mouth).related, None);
    assert_eq!(report(RiverReport::Flood).related, Some(WarehousePrimary::CacheEntryMemory));
}

#[test]
fn only_declared_settings_are_kept_even_when_the_engine_can_attach_any_read() {
    let keep = |kind| keep_settings::<_, _, Scan>(river, kind);
    assert!(keep(RiverReport::Flood).is_none());
    let mut scan = Scan::of_the_river(vec![]);
    keep(RiverReport::Basin).unwrap()(&mut scan, Box::new(())).unwrap();
    assert_eq!(scan.facts().collect::<Vec<_>>(), [&RiverFact::Basin("upper")]);
}

#[test]
fn an_operational_window_requires_an_operational_read_and_a_valid_native_scope() {
    use crate::{CollectionStop, own_rows::OperationalWindowSource};
    use culprit_model::identity::ConfiguredConnectionIdentity;

    let capture = Capture::flood();
    let mut read = capture.lend(true).unwrap();
    let refused = |read: &SavedRead<'_, HostFact, HostDataset, SavedSource>| {
        let error = read.operational_capture().err().expect("invalid operational input");
        assert_eq!(error.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::InvalidPage)));
    };
    refused(&read);
    read.dataset = DatasetFields::Operational;
    let accepted = read.operational_capture().unwrap();
    assert_eq!(accepted.target, &database());
    assert_eq!(accepted.sources, read.declared);
    let valid = read.context.clone();
    read.context.observed_until = "2026-01-02T03:03:00Z".into();
    refused(&read);
    read.context = valid;
    read.context.target = CollectionTarget::ConfiguredConnection(
        ConfiguredConnectionIdentity::new("source", &"a".repeat(64), "river", RIVER).unwrap(),
    );
    refused(&read);
}

#[test]
fn a_host_capture_checks_the_snapshot_before_lending_an_operational_window() {
    use crate::{CollectionStop, own_rows::OperationalWindowSource};
    let mut source = Capture::flood().source;
    let refused = |source: &SavedSource| {
        let error = source.operational_capture().err().expect("invalid snapshot");
        assert_eq!(error.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::InvalidPage)));
    };
    refused(&source);
    source.snapshot.dataset = DatasetFields::Operational;
    let accepted = source.operational_capture().unwrap();
    assert_eq!(accepted.context.observed_from, source.snapshot.observed_from);
    assert_eq!(accepted.sources, source.snapshot.sources);
    source.snapshot.records += 1;
    refused(&source);
}

#[test]
fn coverage_counts_only_observations_of_the_requested_source_even_when_keys_repeat() {
    let mut capture = Capture::basin();
    capture.rows[0].saved.key = "shared".into();
    capture.rows[1].saved.key = "shared".into();
    let read = capture.lend(true).unwrap();
    let count = |source| read.rows.iter().filter(|row| row.sample.is_from(source)).count();
    assert_eq!(count("lower"), 1);
    assert_eq!(count("upper"), 1);
    assert_eq!(count("shared"), 0);
    assert_eq!(count("LOWER"), 0);
}

#[test]
fn a_report_of_several_sources_says_for_each_how_it_ended() {
    let mut capture = Capture::basin();
    let made = capture.explain(RiverReport::Basin, true).unwrap();
    assert_eq!(made.1, ["Danube", "north 3", "south 7"]);
    assert_eq!(made.2, [SourceState::Collected; 2]);

    capture.rows.pop();
    capture.source.snapshot.sources[1] =
        StateSourceCoverage::unavailable("lower".into(), ErrorCode::PermissionDenied, None);
    let made = capture.explain(RiverReport::Basin, true).unwrap();
    assert_eq!(made.2, [SourceState::Collected, SourceState::Unavailable]);
}

#[test]
fn a_capture_that_lost_rows_names_the_source_that_they_came_from() {
    let mut capture = Capture::basin();
    assert!(capture.lend(true).unwrap().is_complete());
    assert!(matches!(capture.lend(false).unwrap().kept, Kept::Unproven));

    capture.rows.pop();
    let read = capture.lend(false).unwrap();
    let Kept::Without(sources) = &read.kept else { panic!("a row is missing") };
    let named: Vec<_> = sources.iter().map(|source| (source.coverage.source.as_str(), source.kept)).collect();
    assert_eq!(named, [("lower", 0)]);
    assert_refused(capture.lend(true), DeliveryProblem::Integrity);
}

#[test]
fn a_report_about_one_source_of_several_gets_only_its_rows_and_its_outcome() {
    let mut capture = Capture::basin();
    let mouth =
        |levels: &[&str], state| (RiverReport::Mouth, levels.iter().map(|&level| level.into()).collect(), vec![state]);
    assert_eq!(capture.explain(RiverReport::Mouth, true).unwrap(), mouth(&["south 7"], SourceState::Collected));

    // The other source delivered something that the host knows and no engine can be lent.
    let upper = capture.rows[0].fact.take();
    assert_eq!(capture.explain(RiverReport::Mouth, true).unwrap(), mouth(&["south 7"], SourceState::Collected));
    assert_refused(capture.explain(RiverReport::Basin, true), DeliveryProblem::Integrity);
    capture.rows[0].fact = upper;

    // The row that is missing belongs to the other source. The archive still can't prove that this one has all.
    let upper = capture.rows.remove(0);
    assert!(matches!(capture.lend_sources(Some(&["lower"]), false).unwrap().kept, Kept::Unproven));
    capture.rows[0] = upper;
    let read = capture.lend_sources(Some(&["lower"]), false).unwrap();
    assert!(matches!(&read.kept, Kept::Without(sources) if sources[0].kept == 0));

    capture.source.snapshot.sources[1] =
        StateSourceCoverage::unavailable("lower".into(), ErrorCode::PermissionDenied, None);
    capture.source.snapshot.records = 1;
    assert_eq!(capture.explain(RiverReport::Mouth, true).unwrap(), mouth(&[], SourceState::Unavailable));

    capture.source.snapshot.sources[1].source = "middle".into();
    assert_refused(capture.explain(RiverReport::Mouth, true), DeliveryProblem::UnsupportedSchema);
}

#[test]
fn a_report_about_some_sources_takes_as_many_of_them_as_the_capture_asked() {
    let mut capture = Capture::basin();
    let foggy = StateSourceCoverage::observed("fog".into(), 1, true);
    capture.source.snapshot.sources.insert(1, foggy);
    capture.source.snapshot.records = 3;
    capture.rows.insert(1, Row::of("fog", "west", HostFact::Well));
    let named = |asked: &[&str]| -> Vec<String> {
        let read = capture.lend_sources(Some(asked), true).unwrap();
        assert_eq!((read.records, read.declared.len()), (3, 3), "the header is the whole capture's");
        assert_eq!(read.rows.len(), read.sources.len());
        read.sources.iter().map(|coverage| coverage.source.to_string()).collect()
    };
    // In the order of the read. A source that it never asked is no gap.
    assert_eq!(named(&["lower", "delta", "upper"]), ["upper", "lower"]);
    assert_eq!(named(&["delta", "lower"]), ["lower"]);

    // Such a report never gets a source that it isn't about.
    let read = capture.lend_sources(Some(&["upper", "lower"]), true).unwrap();
    assert_refused(report(RiverReport::Mouth).explain(&read), DeliveryProblem::Integrity);
}

#[test]
fn a_capture_of_something_else_is_refused_before_its_rows_are_read() {
    let mut other = Capture::flood();
    other.rows = vec![Row::of("gauges", "north", HostFact::Well), Row::of("gauges", "south", HostFact::Well)];
    for (target, dataset) in
        [(shared(SharedResourceKind::Instance), FLOOD), (database(), LOCKS), (database(), DatasetFields::Operational)]
    {
        other.source.target = target;
        other.source.snapshot.dataset = dataset.map_native(HostDataset::from);
        assert_refused(other.explain(RiverReport::Flood, true), DeliveryProblem::UnsupportedSchema);
    }
    let mut pool = Capture::basin();
    pool.source.target = shared(SharedResourceKind::Pool);
    assert_refused(pool.explain(RiverReport::Basin, true), DeliveryProblem::UnsupportedSchema);
}

#[test]
fn a_report_about_a_database_or_an_instance_takes_both_and_nothing_else_that_is_shared() {
    let mut capture = Capture::basin();
    for target in [shared(SharedResourceKind::Instance), database()] {
        capture.source.target = target;
        assert_eq!(capture.explain(RiverReport::Mouth, true).unwrap().1, ["south 7"]);
    }
    capture.source.target = shared(SharedResourceKind::Pool);
    assert_refused(capture.explain(RiverReport::Mouth, true), DeliveryProblem::UnsupportedSchema);
}

#[test]
fn one_report_can_explain_captures_of_several_datasets() {
    let mut capture = Capture::basin();
    capture.source.snapshot.dataset = DatasetFields::Operational;
    assert_eq!(capture.explain(RiverReport::Basin, true).unwrap().1.len(), 3);
}

/// The capture of a well may have the same dataset and the same kind of place. The river still has nothing to say about it.
#[test]
fn a_capture_of_another_engine_is_refused_before_its_rows_are_read() {
    let river = Capture::flood();
    let accepts = |target: &CollectionTarget| report(RiverReport::Flood).accepts(target, &river.source.snapshot);
    assert!(accepts(&river.source.target).is_ok());
    assert_refused(accepts(&database_of(WELL)), DeliveryProblem::UnsupportedSchema);
    let mut capture = Capture::flood();
    capture.source.target = database_of(WELL);
    let read = capture.lend(true).unwrap();
    assert_refused(report(RiverReport::Flood).explain(&read), DeliveryProblem::UnsupportedSchema);
}

#[test]
fn a_row_or_a_scope_of_another_engine_refuses_the_capture() {
    let mut capture = Capture::flood();
    capture.rows[1].fact = Some(HostFact::Well);
    assert_refused(capture.explain(RiverReport::Flood, true), DeliveryProblem::Integrity);
    let mut capture = Capture::basin();
    capture.scope = Some(HostFact::Well);
    assert_refused(capture.explain(RiverReport::Basin, true), DeliveryProblem::Integrity);
}

#[test]
fn a_row_without_a_fact_is_lent_only_with_a_shared_body() {
    let mut capture = Capture::flood();
    capture.rows[1].fact = None;
    assert_refused(capture.lend(true), DeliveryProblem::Integrity);
    capture.rows[1].counters = Some(counted());
    let read = capture.lend(true).unwrap();
    assert!(matches!(read.rows[1].body, ReadBody::Shared(SharedBody::Counters(_))));
    // This report is only about the facts of its engine.
    assert_refused(report(RiverReport::Flood).explain(&read), DeliveryProblem::Integrity);
}

#[test]
fn a_row_of_a_source_that_nobody_declared_refuses_the_capture() {
    let mut capture = Capture::flood();
    capture.rows[1].saved.source = "wells".into();
    assert_refused(capture.lend(false), DeliveryProblem::Integrity);
    // Also if the report isn't about that row.
    assert_refused(capture.lend_sources(Some(&["gauges"]), false), DeliveryProblem::Integrity);
}

#[test]
fn a_report_of_one_source_refuses_a_capture_of_two() {
    let mut capture = Capture::flood();
    capture.source.snapshot.sources.push(StateSourceCoverage::observed("wells".into(), 0, true));
    assert_refused(capture.explain(RiverReport::Flood, true), DeliveryProblem::Integrity);
}

#[test]
fn a_later_scan_keeps_a_capture_beside_its_own_facts_if_the_engine_says_how() {
    let own = || Scan::of_the_river(vec![HostFact::Well, HostFact::River(RiverFact::Level(3))]);
    let mut scan = own();
    let kept = |kind, dataset: DatasetFields<RiverDataset>| {
        keep::<_, _, _, Scan>(river, kind, dataset.map_native(HostDataset::from))
    };
    kept(RiverReport::Flood, FLOOD).unwrap()(&mut scan, Box::new(7)).unwrap();
    assert_eq!(scan.facts().collect::<Vec<_>>(), [&RiverFact::Level(3), &RiverFact::Level(7)]);
    assert!(kept(RiverReport::Mouth, LOCKS).is_none());
    // One report, two datasets, and only one has a place in a scan.
    assert!(kept(RiverReport::Basin, LOCKS).is_some());
    assert!(kept(RiverReport::Basin, DatasetFields::Operational).is_none());
    // The engine isn't asked about a dataset that the report isn't made from.
    assert!(kept(RiverReport::Flood, LOCKS).is_none());
    // The engine sees what the scan is about, and what the scan has counted itself.
    for refused in
        [Scan { about: shared(SharedResourceKind::Instance), ..own() }, Scan { counted: vec![counted()], ..own() }]
    {
        let mut scan = refused;
        assert!(kept(RiverReport::Flood, FLOOD).unwrap()(&mut scan, Box::new(7)).is_err());
        assert_eq!(scan.facts().collect::<Vec<_>>(), [&RiverFact::Level(3)]);
    }
}

#[test]
fn a_local_report_shows_the_original_row_and_only_where_it_is_offered() {
    struct Originals(HostFact, Option<HostFact>, CollectionTarget);
    impl SavedRows<HostFact> for Originals {
        fn fact(&self, key: &str) -> Result<&HostFact> {
            (key == "north").then_some(&self.0).ok_or_else(|| DeliveryProblem::Integrity.error())
        }
        fn reference(&self, key: &str) -> String {
            format!("hidden {}", key.len())
        }
        fn scope(&self) -> Result<Option<&HostFact>> {
            Ok(self.1.as_ref())
        }
        fn target_partition(&self) -> (&CollectionTarget, &SourcePartition) {
            (&self.2, &SourcePartition::Target)
        }
    }
    let level = || HostFact::River(RiverFact::Level(3));
    let made = Capture::flood().explain(RiverReport::Flood, true).unwrap();
    let local = report(RiverReport::Flood).local.unwrap();
    assert_eq!(local.without_query_grant, WithoutQueryGrant::Refused);
    let shown = |rows: Originals| local.json(&made, &rows, None);
    let alone = json!({ "gauges": 2, "north": 3, "row": "hidden 5", "river": null });
    assert_eq!(shown(Originals(level(), None, database())).unwrap(), alone);
    let whole = shown(Originals(level(), Some(HostFact::River(RiverFact::Basin("whole river"))), database())).unwrap();
    assert_eq!(whole["river"], "whole river");
    assert_refused(shown(Originals(HostFact::Well, None, database())), DeliveryProblem::Integrity);
    // What another engine recorded about its read doesn't pass for the river's.
    assert_refused(shown(Originals(level(), Some(HostFact::Well), database())), DeliveryProblem::Integrity);
    assert!(report(RiverReport::Basin).local.is_none());
}

#[test]
fn a_window_lists_who_holds_memory_for_a_report_that_says_so_and_never_for_another_one() {
    let made = |kind| (kind, vec![], vec![]);
    let Some(SavedWindow::Memory(window)) = report(RiverReport::Basin).window else { panic!("the basin's memory") };
    assert_eq!(window.kind, WindowMemoryGrantKind::SessionMemory);
    assert_eq!(window.participants(&made(RiverReport::Basin)).unwrap(), &*DAMS);
    assert_refused(window.participants(&made(RiverReport::Flood)), DeliveryProblem::Integrity);
    assert!(report(RiverReport::Flood).window.is_none());
    assert!(matches!(report(RiverReport::Mouth).window, Some(SavedWindow::Listed)));
}

/// A reading as the river's engine records it. An older one keeps the host's rows inside.
#[derive(Clone, Debug, PartialEq)]
enum Reading<Row> {
    Level(u32),
    Earlier(Vec<Row>),
}

impl<Row: HostRow> KeptFact for Reading<Row> {
    type Row = Row;
}

#[derive(Clone, Debug, PartialEq)]
struct KeptRow {
    source: ObservedSourceId,
    key: String,
    reading: Reading<KeptRow>,
}

impl KeptRow {
    fn new(key: &str, reading: Reading<KeptRow>) -> Self {
        Self { source: "gauges".into(), key: key.into(), reading }
    }
}

impl StoredRow for KeptRow {
    fn sample(&self) -> ObservedSample<'_> {
        ObservedSample::plain(&self.source, &self.key, MeasurementScope::Database)
    }
    fn is_valid(&self) -> bool {
        true
    }
    fn shared_body(&self) -> Option<SharedBody<'_>> {
        None
    }
}

impl HostRow for KeptRow {
    type Session = Infallible;
    type Lock = Infallible;
    type Source = ();
    fn rename(&mut self, key: String) {
        self.key = key;
    }
}

impl Lends<Reading<KeptRow>> for KeptRow {
    fn lend(&self) -> Option<&Reading<KeptRow>> {
        Some(&self.reading)
    }
}

/// The rule of the river's engine, written once.
fn highest<Row>(rows: &[Row]) -> Option<u32>
where
    Row: EngineRow + Lends<Reading<Row::Kept>>,
    Row::Kept: Lends<Reading<Row::Kept>>,
{
    let level = |row: &Row| match row.lend()? {
        Reading::Level(level) => Some(*level),
        Reading::Earlier(rows) => highest(rows),
    };
    rows.iter().filter_map(level).max()
}

#[test]
fn one_rule_reads_the_rows_of_the_host_and_those_of_a_saved_report() {
    let rows = [
        KeptRow::new("north", Reading::Level(3)),
        KeptRow::new("south", Reading::Earlier(vec![KeptRow::new("south", Reading::Level(7))])),
    ];
    assert_eq!(highest(&rows), Some(7));
    let lent: Vec<_> = rows
        .iter()
        .map(|row| ReadRow { sample: row.sample(), body: ReadBody::Own(&row.reading), receipt: None })
        .collect();
    assert_eq!(highest(&lent), Some(7));
    assert_eq!(StoredRow::sample(&lent[1]).key, "south");
}
