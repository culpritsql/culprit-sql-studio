//! Write what an engine reads out of a saved capture into a scan. The engine says what belongs to which place. Nothing
//! but this file writes there.
use super::{Result, invalid};
use crate::{
    ConnectionOutcomeSnapshot, NativeIndexFacts, NativeSnapshotFacts, Observation, ObservationBody, Pressure,
    SnapshotDraft,
    evidence::NativeProjection,
    facts::EngineFact,
    telemetry::{
        CollectionDescription, NativeDataset, ReplicationFact, RowRules, SnapshotDataset, SourceObservation,
        SourceReadQuestion, TelemetryRecord, checked_wait_counters,
    },
    waits::PressureNative,
};
use culprit_checks::replica_lag::{Lasting, missing_confirmation};
use culprit_evidence::original_projection::{
    SelectedOriginals,
    changes::preceding_replication,
    coverage::RetainedCoverage,
    finding::OperationalEvidence,
    query_history::{QueryDefinitionSelection, history_beside},
    state::{CapturedRows, record_sources},
};
use culprit_model::{
    EngineId, SourceId, SourceOutcome, SourceState,
    catalog::{IndexStat, TableStat},
    coverage::{source_gap, sources},
    derived_diagnosis::{DerivedOutputGap, EvidenceUse},
    locate_error,
    native_counters::NativeCounterSet,
    resources::{Replica, SequenceCapacity},
};
use culprit_protocol::{
    CollectionTarget, ObservedSample, ProjectedFindings,
    saved_scan::{
        CaptureSubject, CopyFact, DatabaseWaits, EarlierCapture, MeasuredRow, OwnParts, SavedCapture, SavedRow,
        SavedScans, SavedSource, ScanAnswer, ScanCatalog, ScanParts, ScanRead, ScanSources, ScanUse,
    },
    wait_semantics::{WaitCounterObservation, counters::WaitCounterRead},
};
use std::{convert::Infallible, sync::LazyLock};

/// An engine without such a part never makes one.
macro_rules! none_of_its_own {
    ($($place:ty),+) => {
        $(impl From<Infallible> for $place {
            fn from(never: Infallible) -> Self {
                match never {}
            }
        })+
    };
}
none_of_its_own!(NativeSnapshotFacts, PressureNative, NativeIndexFacts);

impl From<NativeIndexFacts> for Option<Infallible> {
    fn from(_: NativeIndexFacts) -> Self {
        None
    }
}

impl<Index> ScanCatalog<Index> for SnapshotDraft
where
    NativeIndexFacts: From<Index> + Into<Option<Index>>,
{
    fn each_table(&mut self, edit: &mut dyn FnMut(&mut TableStat)) {
        self.tables.iter_mut().for_each(|table| edit(&mut table.base));
    }

    fn each_index(&mut self, edit: &mut dyn FnMut(&IndexStat, &mut Option<Index>)) {
        for index in &mut self.indexes {
            let mut own = index.native.take().and_then(Into::into);
            edit(&index.base, &mut own);
            index.native = own.map(Into::into);
        }
    }
}

impl SavedRow for Observation {
    fn sample(&self) -> ObservedSample<'_> {
        self.observed_sample()
    }

    fn counters(&self) -> Option<&NativeCounterSet> {
        let ObservationBody::CounterSet(counters) = &self.body else { return None };
        Some(counters)
    }

    fn sequence(&self) -> Option<&SequenceCapacity> {
        self.body.sequence()
    }
}

/// The other captures that belong to one, for a read that needs more than its own rows.
#[derive(Clone, Copy, Default)]
pub struct Beside<'a> {
    /// The same capture one round earlier, for what counts only when it lasts.
    before: Option<&'a NativeProjection<'a>>,
    /// The newest query history of the same database, for the texts of its statements.
    history: Option<&'a NativeProjection<'a>>,
}

impl<'a> Beside<'a> {
    pub fn select(selection: &SelectedOriginals<'a, TelemetryRecord>) -> Result<Self> {
        Ok(Self { before: preceding_replication(selection)?, history: history_beside(selection)? })
    }
}

/// An engine's saved captures, without the type of its facts.
pub trait SavedCaptures: RowRules {
    /// What the checks do with this kind of capture.
    fn use_in_scan(&self, source: SavedSource<NativeDataset>, subject: CaptureSubject) -> ScanUse<()>;
    /// Whether this kind of capture names statements whose texts are in another one.
    fn needs_statements(&self, source: SavedSource<NativeDataset>, subject: CaptureSubject) -> bool;
    /// Only for a dataset that the engine reads for a scan.
    fn write(
        &self,
        dataset: SnapshotDataset,
        original: &NativeProjection<'_>,
        beside: Beside<'_>,
        snapshot: &mut SnapshotDraft,
        measured: &mut OperationalEvidence,
    ) -> Result<()>;
}

/// Where an engine's facts and datasets stand in the unions of this package.
pub(crate) struct Host<Own: SavedScans<CollectionDescription, Observation>> {
    pub fact: fn(&EngineFact) -> Option<&Own>,
    pub dataset: fn(NativeDataset) -> Option<Own::Dataset>,
    pub question: fn(SourceReadQuestion) -> Option<Own::Question>,
}

culprit_knowledge_roster::engine_captures! {
    fn engine_captures of EngineFact on NativeDataset asking SourceReadQuestion, placed by Host as SavedCaptures
}

/// The answers of one engine about its saved captures. An engine that Culprit has no code for has shared captures only.
pub fn captures_of(engine: &EngineId) -> &'static dyn SavedCaptures {
    static ENGINES: LazyLock<Vec<(EngineId, Box<dyn SavedCaptures>)>> = LazyLock::new(engine_captures);
    ENGINES.iter().find(|(id, _)| id == engine).map_or(&SharedCaptures, |(_, captures)| &**captures)
}

type Recorded<Own> = <Own as SavedScans<CollectionDescription, Observation>>::Recorded;

impl<Own: SavedScans<CollectionDescription, Observation>> Host<Own> {
    /// A dataset of another engine is none that this one collects.
    fn answer(
        &self,
        source: SavedSource<NativeDataset>,
        subject: CaptureSubject,
    ) -> ScanAnswer<Own, CollectionDescription, Observation> {
        let Some(source) = source.try_map_native(self.dataset) else { return ScanUse::NotCollected };
        let about_a_database = Own::use_in_scan(source);
        match subject {
            CaptureSubject::OneDatabase => about_a_database,
            CaptureSubject::WholeServer => {
                Own::use_for_a_server(source).unwrap_or_else(|| without_a_database(about_a_database))
            }
        }
    }
}

/// The checks would read this capture if it were about one database, and none of them judges a whole server by it.
fn without_a_database<Read>(about_a_database: ScanUse<Read>) -> ScanUse<Read> {
    match about_a_database {
        ScanUse::Read(_) | ScanUse::Shared | ScanUse::Registered => ScanUse::EvidenceOnly(EvidenceUse::SharedResource),
        other @ (ScanUse::EvidenceOnly(_) | ScanUse::AwaitsCheck(_) | ScanUse::NotCollected) => other,
    }
}

/// An engine that Culprit has no code for. Only what every engine's captures share is read.
pub(crate) struct SharedCaptures;

impl SavedCaptures for SharedCaptures {
    fn use_in_scan(&self, source: SavedSource<NativeDataset>, subject: CaptureSubject) -> ScanUse<()> {
        let about_a_database = if is_shared(source) { ScanUse::Shared } else { ScanUse::NotCollected };
        match subject {
            CaptureSubject::OneDatabase => about_a_database,
            CaptureSubject::WholeServer => without_a_database(about_a_database),
        }
    }

    fn needs_statements(&self, _: SavedSource<NativeDataset>, _: CaptureSubject) -> bool {
        false
    }

    fn write(
        &self,
        _dataset: SnapshotDataset,
        _original: &NativeProjection<'_>,
        _beside: Beside<'_>,
        _snapshot: &mut SnapshotDraft,
        _measured: &mut OperationalEvidence,
    ) -> Result<()> {
        Err(locate_error!(invalid()))
    }
}

/// The captures that the host reads the same way for every engine. The dispatch of a replay has a branch for each.
pub fn is_shared(source: SavedSource<NativeDataset>) -> bool {
    match source {
        SavedSource::QueryHistory | SavedSource::DeadlockHistory => true,
        SavedSource::ResourceHistory | SavedSource::Activity => false,
        SavedSource::Snapshot(dataset) => {
            matches!(dataset, SnapshotDataset::StatementCounters | SnapshotDataset::Settings)
                || dataset.supports_standalone_catalog()
        }
    }
}

/// What the checks do with this capture. `None` for what Culprit writes about itself.
pub(crate) fn use_in_scan(source: &CollectionDescription) -> Option<ScanUse<()>> {
    let saved = SavedSource::of(source.observation.collection())?;
    let subject = CaptureSubject::of(&source.target)?;
    Some(captures_of(&source.target.engine()).use_in_scan(saved, subject))
}

/// Whether the checks can judge this capture only with the texts from a query history of the same database.
pub fn needs_statements(source: &CollectionDescription) -> bool {
    let saved = SavedSource::of(source.observation.collection()).zip(CaptureSubject::of(&source.target));
    let captures = captures_of(&source.target.engine());
    saved.is_some_and(|(saved, subject)| captures.needs_statements(saved, subject))
}

/// Why no check looked for findings in this capture.
pub(crate) fn without_findings<Finding>(source: &CollectionDescription) -> ProjectedFindings<Finding> {
    match use_in_scan(source) {
        Some(ScanUse::EvidenceOnly(used_for)) => ProjectedFindings::EvidenceOnly(used_for),
        Some(ScanUse::AwaitsCheck(checks)) => ProjectedFindings::AwaitsCheck(checks),
        _ => ProjectedFindings::Unavailable(DerivedOutputGap::AnalysisSourceUnavailable),
    }
}

impl<Own> SavedCaptures for Host<Own>
where
    Own: SavedScans<CollectionDescription, Observation>,
    Self: RowRules,
    EngineFact: From<Own>,
    Recorded<Own>: OwnParts,
    NativeSnapshotFacts: From<<Recorded<Own> as OwnParts>::Scan>,
    PressureNative: From<<Recorded<Own> as OwnParts>::Pressure>,
    NativeIndexFacts: From<<Recorded<Own> as OwnParts>::Index> + Into<Option<<Recorded<Own> as OwnParts>::Index>>,
{
    fn use_in_scan(&self, source: SavedSource<NativeDataset>, subject: CaptureSubject) -> ScanUse<()> {
        self.answer(source, subject).map(|_| ())
    }

    fn needs_statements(&self, source: SavedSource<NativeDataset>, subject: CaptureSubject) -> bool {
        matches!(self.answer(source, subject), ScanUse::Read(ScanRead::WithStatements(_)))
    }

    fn write(
        &self,
        dataset: SnapshotDataset,
        original: &NativeProjection<'_>,
        beside: Beside<'_>,
        snapshot: &mut SnapshotDraft,
        measured: &mut OperationalEvidence,
    ) -> Result<()> {
        let subject = CaptureSubject::of(&original.source().target).ok_or_else(|| locate_error!(invalid()))?;
        let ScanUse::Read(read) = self.answer(SavedSource::Snapshot(dataset), subject) else {
            return Err(locate_error!(invalid()));
        };
        match read {
            ScanRead::Rows(explain) | ScanRead::WithStatements(explain) => {
                let source = original.source();
                let scope = match &source.observation {
                    SourceObservation::Snapshot { header: None, scope: Some(fact), .. } => (self.fact)(fact),
                    _ => None,
                };
                let rows = CapturedRows::<Observation>::verified_points(original)?;
                let settings = std::mem::take(&mut snapshot.settings);
                let complete = original.is_read_complete();
                let history = beside.history.filter(|_| matches!(read, ScanRead::WithStatements(_)));
                let texts = history.map(NativeProjection::query_definitions).transpose()?.flatten();
                let statements = texts.as_ref().map(QueryDefinitionSelection::evidence);
                let before = beside.before.map(|before| earlier(CapturedRows::verified_points(before)?, before));
                let before = before.transpose()?;
                let capture = SavedCapture {
                    identity: &original.original().capture,
                    source,
                    scope,
                    settings: &settings,
                    statements,
                    before,
                    rows,
                    complete,
                };
                let parts = explain(&capture)?;
                write_parts(parts, source, &capture.rows, complete, snapshot, measured)?;
                snapshot.settings = settings;
                Ok(())
            }
            ScanRead::Facts(explain) => {
                let source = original.source();
                let rows = own_facts(original, self.fact)?;
                let before = beside.before.map(|before| earlier(own_facts(before, self.fact)?, before)).transpose()?;
                let complete = original.is_read_complete();
                let settings = &snapshot.settings;
                let capture = SavedCapture {
                    identity: &original.original().capture,
                    source,
                    scope: None,
                    settings,
                    statements: None,
                    before,
                    rows,
                    complete,
                };
                let parts = explain(&capture)?;
                write_parts(parts, source, &[], complete, snapshot, measured)
            }
            ScanRead::Waits(explain) => write_waits(explain, original, snapshot, measured),
            ScanRead::Copies(explain) => {
                let copies = |original| copies(original, self.fact, explain);
                write_copies(copies(original)?, beside.before.map(copies).transpose()?, original, snapshot, measured)
            }
        }
    }
}

/// The rows of a capture that keeps nothing but the engine's own facts.
fn own_facts<'a, Own>(
    original: &'a NativeProjection<'a>,
    own: fn(&EngineFact) -> Option<&Own>,
) -> Result<Vec<(usize, &'a Own)>> {
    let facts = original.records().iter().enumerate().map(|(position, row)| {
        let fact = match &row.row().record {
            TelemetryRecord::Tuning(row) => Some(row.own_fact()),
            TelemetryRecord::Operational(row) => row.body.engine_fact(),
            _ => None,
        };
        fact.and_then(own).map(|fact| (position, fact)).ok_or_else(|| locate_error!(invalid()))
    });
    facts.collect()
}

fn earlier<'a, Row>(rows: Vec<(usize, &'a Row)>, original: &NativeProjection<'_>) -> Result<EarlierCapture<'a, Row>> {
    let rows = rows.into_iter().map(|(_, row)| row).collect();
    Ok(EarlierCapture { rows, complete: original.is_read_complete() })
}

fn write_parts<Own>(
    parts: ScanParts<Own, Recorded<Own>>,
    source: &CollectionDescription,
    rows: &[(usize, &Observation)],
    complete: bool,
    snapshot: &mut SnapshotDraft,
    measured: &mut OperationalEvidence,
) -> Result<()>
where
    Own: SavedScans<CollectionDescription, Observation>,
    EngineFact: From<Own>,
    Recorded<Own>: OwnParts,
    NativeSnapshotFacts: From<<Recorded<Own> as OwnParts>::Scan>,
    PressureNative: From<<Recorded<Own> as OwnParts>::Pressure>,
    NativeIndexFacts: From<<Recorded<Own> as OwnParts>::Index> + Into<Option<<Recorded<Own> as OwnParts>::Index>>,
{
    let ScanParts {
        sources,
        delivers,
        pressure,
        counts_connections,
        spaces,
        sequences,
        suggested_indexes,
        upkeep,
        facts,
        observed,
        recorded,
        own_pressure,
        catalog,
        measured: selected,
        about,
        about_the_server,
    } = parts;
    match sources {
        ScanSources::Explained(outcomes) => {
            for outcome in outcomes {
                RetainedCoverage::record(&mut snapshot.sources, outcome);
            }
        }
        ScanSources::AsRead => {
            let header = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
            let names = rows.iter().map(|(_, row)| row.source.as_str());
            record_sources(&mut snapshot.sources, &header.sources, names, complete)?;
        }
    }
    for &capability in delivers {
        snapshot.server.deliver(capability);
    }
    if let Some(base) = pressure {
        snapshot.pressure.get_or_insert_with(Pressure::default).base = base;
    }
    if let Some(own) = own_pressure {
        snapshot.pressure.get_or_insert_with(Pressure::default).native = own.into();
    }
    if counts_connections {
        let read = ConnectionOutcomeSnapshot::from_source(source, rows.iter().map(|&(_, row)| row))?;
        snapshot.pressure.get_or_insert_with(Pressure::default).native.connection_outcomes = Some(Box::new(read));
    }
    if let Some(spaces) = spaces {
        snapshot.set_spaces(spaces);
    }
    if let Some(sequences) = sequences {
        snapshot.set_sequences(sequences);
    }
    if let Some(requests) = suggested_indexes {
        snapshot.missing_indexes = requests;
    }
    for fact in facts {
        snapshot.set_own_fact(fact.into())?;
    }
    let observed =
        observed.into_iter().map(|(source, fact)| Observation::database(source, ObservationBody::Engine(fact.into())));
    snapshot.observations.extend(observed);
    if let Some(recorded) = recorded {
        snapshot.native = Some(recorded.into());
    }
    if let Some(edit) = catalog {
        edit(snapshot);
    }
    if let Some(reading) = upkeep {
        snapshot.posture_or_insert_default()?.record(reading);
        RetainedCoverage::record_posture(&mut snapshot.sources)?;
    }
    record_rows(selected, measured);
    for (subject, position) in about {
        measured.record_subject(subject, position);
    }
    if let CollectionTarget::Shared(server) = &source.target {
        for position in about_the_server {
            measured.record_subject(server.native.id.clone(), position);
        }
    }
    Ok(())
}

fn write_waits(
    explain: fn(&WaitCounterRead<'_>, &[&WaitCounterObservation]) -> Result<DatabaseWaits>,
    original: &NativeProjection<'_>,
    snapshot: &mut SnapshotDraft,
    measured: &mut OperationalEvidence,
) -> Result<()> {
    let read = original
        .source()
        .retained_wait_counters(CapturedRows::from_original(original)?, original.is_read_complete())?;
    let rows = original.records().iter().map(|row| match &row.row().record {
        TelemetryRecord::WaitCounter(row) => Ok(row),
        _ => Err(locate_error!(invalid())),
    });
    let rows = rows.collect::<Result<Vec<_>>>()?;
    let checked = checked_wait_counters(&read, &snapshot.server.engine).ok_or_else(|| locate_error!(invalid()))?;
    let explained = explain(&checked, &rows)?;
    for outcome in culprit_checks::views::wait_counters::source_outcomes(&checked)? {
        RetainedCoverage::record(&mut snapshot.sources, outcome);
    }
    snapshot.waits = explained.waits;
    snapshot.pressure.get_or_insert_with(Pressure::default).native.wait_counters = Some(Box::new(read));
    record_rows(explained.measured, measured);
    Ok(())
}

type SeenCopies = Vec<(usize, Replica)>;

/// The copies that a capture is about, each with the position of its row.
fn copies<Own>(
    original: &NativeProjection<'_>,
    own: fn(&EngineFact) -> Option<&Own>,
    explain: fn(CopyFact<'_, Own>) -> Option<Replica>,
) -> Result<SeenCopies> {
    let mut seen = Vec::new();
    for (position, row) in original.records().iter().enumerate() {
        let TelemetryRecord::Replication(row) = &row.row().record else { return Err(locate_error!(invalid())) };
        let fact = match &row.fact {
            ReplicationFact::Native(sample) => CopyFact::Counted(sample),
            ReplicationFact::Engine(fact) => CopyFact::Own(own(fact).ok_or_else(|| locate_error!(invalid()))?),
        };
        seen.extend(explain(fact).map(|copy| (position, copy)));
    }
    Ok(seen)
}

fn write_copies(
    now: SeenCopies,
    before: Option<SeenCopies>,
    original: &NativeProjection<'_>,
    snapshot: &mut SnapshotDraft,
    measured: &mut OperationalEvidence,
) -> Result<()> {
    let header = original.source().observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let names = original.records().iter().filter_map(|row| match &row.row().record {
        TelemetryRecord::Replication(row) => Some(row.source.as_str()),
        _ => None,
    });
    record_sources(&mut snapshot.sources, &header.sources, names, original.is_read_complete())?;
    let before: Vec<_> = before.unwrap_or_default().into_iter().map(|(_, copy)| copy).collect();
    let advice = <dyn crate::NativeReplication>::for_engine(&snapshot.server.engine).lag_advice();
    let lasting = Lasting::between(&before, now, &snapshot.server, advice);
    let reads: Vec<_> = header.sources.iter().map(|read| read.source.as_str()).collect();
    let gap = if lasting.unconfirmed { Some(missing_confirmation()) } else { source_gap(&snapshot.sources, &reads) };
    // The check asks about all copies, whatever the engine calls its reads of them.
    let copies = SourceOutcome {
        source: SourceId::from_static(sources::REPLICATION),
        state: if gap.is_some() { SourceState::Partial } else { SourceState::Collected },
        reason: gap,
    };
    RetainedCoverage::record(&mut snapshot.sources, copies);
    let pressure = snapshot.pressure.get_or_insert_with(Pressure::default);
    for (position, copy) in lasting.copies {
        measured.record_subject(copy.name.clone(), position);
        pressure.replicas.push(copy);
    }
    Ok(())
}

fn record_rows(rows: Vec<MeasuredRow>, measured: &mut OperationalEvidence) {
    for (cause, position) in rows {
        measured.record(cause, position);
    }
}
