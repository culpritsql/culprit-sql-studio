//! Write what an engine reads out of a saved capture into a scan. The engine says what belongs to which place. Nothing
//! but this file writes there.
use super::{Result, catalogs::CatalogRules, invalid};
use crate::{
    ConnectionOutcomeSnapshot, NativeIndexFacts, NativeQueryCosts, NativeSnapshotFacts, Observation, ObservationBody,
    Pressure, SnapshotDraft, WorkloadNative,
    evidence::{EvidenceCapture, NativeProjection},
    facts::EngineFact,
    telemetry::{
        CollectionDescription, MemberRules, NativeDataset, ReplicationFact, RowRules, SnapshotDataset,
        SourceObservation, SourceReadQuestion, TelemetryRecord, checked_wait_counters,
    },
};
use culprit_check_kit::{captured::Captured, evidence::limit_is_reached, outlook::EarlierLevels};
use culprit_checks::{
    ledger::{ReadInterval, SeenLimits, SeenSamples, levels_before, see_limits, see_samples},
    replica_lag::{Lasting, missing_confirmation},
    sampled_share::subject_key,
    slow_storage::asks_for_statements,
};
use culprit_evidence::original_projection::{
    SelectedOriginals,
    changes::preceding_replication,
    coverage::RetainedCoverage,
    finding::OperationalEvidence,
    query_history::{QueryDefinitionSelection, history_before, history_beside},
    state::{CapturedRows, record_sources},
};
use culprit_model::{
    Capability, Digest, Engine, EngineId, LocalizedText, MissingCapability, Source, SourceId, SourceOutcome,
    SourceState, UtcInstant,
    catalog::{IndexStat, TableStat},
    cause::CauseSubject,
    coverage::{source_gap, sources},
    derived_diagnosis::{DerivedOutputGap, EvidenceUse},
    ledger::{EarlierPages, HourPage},
    locate_error,
    native_counters::NativeCounterSet,
    resources::{self, Replica, SequenceCapacity},
};
use culprit_protocol::{
    CollectionTarget, IntervalRecording, ObservedSample, ProjectedFindings, QueryIdGeneration, SourcePartition,
    TelemetryStream,
    saved_scan::{
        ActiveSamples, CaptureSubject, CopyFact, DatabaseWaits, EarlierCapture, LoggedWork, MeasuredRow,
        MeasuredWorkload, NameShared, OnlyLive, OwnParts, ReadLimits, RowsBySource, SampledUse, SavedCapture,
        SavedIndexReads, SavedRow, SavedScans, SavedSource, ScanAnswer, ScanCatalog, ScanParts, ScanRead, ScanSources,
        ScanUse,
    },
    synthesis_catalog::coverage::{canonical_sources, delivers as catalog_delivers},
    wait_semantics::{WaitCounterObservation, counters::WaitCounterRead},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    sync::LazyLock,
};

const OPERATIONAL: TelemetryStream = TelemetryStream::OperationalSamples;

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
none_of_its_own!(NativeSnapshotFacts, NativeIndexFacts, NativeQueryCosts);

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
    /// The newest one whose statements had all run when the capture was read, for what they needed.
    pub history_before: Option<&'a NativeProjection<'a>>,
    /// All captures of the analysis, the judged one among them.
    pub originals: &'a [&'a NativeProjection<'a>],
    /// What was read of the hours before, and of the same hour. `None` where nobody keeps it.
    pub earlier: Option<&'a EarlierPages>,
}

impl<'a> Beside<'a> {
    pub fn select(
        selection: &SelectedOriginals<'a, TelemetryRecord>,
        earlier: Option<&'a EarlierPages>,
    ) -> Result<Self> {
        Ok(Self {
            before: preceding_replication(selection)?,
            history: history_beside(selection)?,
            history_before: history_before(selection)?,
            originals: selection.all(),
            earlier,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_history(history: Option<&'a NativeProjection<'a>>) -> Self {
        Self { history, history_before: history, ..Self::default() }
    }
}

/// What a capture says about hours. The scan has no place for it.
#[derive(Default)]
pub struct WorkOfHours {
    pub samples: Option<SeenSamples>,
    pub logged: Option<LoggedWork>,
}

/// An engine's saved captures, without the type of its facts.
pub trait SavedCaptures: RowRules + MemberRules + CatalogRules {
    /// What the checks do with this kind of capture.
    fn use_in_scan(&self, source: SavedSource<NativeDataset>, subject: CaptureSubject) -> ScanUse<()>;
    /// Whether this kind of capture names statements whose texts are in another one.
    fn needs_statements(&self, source: SavedSource<NativeDataset>, subject: CaptureSubject) -> bool;
    /// What only this engine can read out of such a capture, if a check needs it as a capability.
    fn supplies(&self, source: SavedSource<NativeDataset>) -> &'static [Source];
    /// Why no capture brings this capability. `None` if one does.
    fn only_live(&self, capability: Capability) -> Option<OnlyLive>;
    /// How to understand the reads in a capture of the indexes. `None` if it has none.
    fn index_reads(&self) -> Option<SavedIndexReads>;
    /// Each source of a capture that the engine reads for a scan, and what the checks do with its rows.
    fn rows(&self, source: SavedSource<NativeDataset>, subject: CaptureSubject) -> RowsBySource;
    /// How long the storage took, if this operational capture says it.
    fn files(&self, original: &NativeProjection<'_>) -> Result<Option<resources::Pressure>>;
    /// How a resource history is read. `None` if no check judges this one.
    fn limits(&self, subject: CaptureSubject) -> Option<ReadLimits>;
    /// How a poll names what several sessions can wait for. `None` if no check judges this one.
    fn shared_waits(&self, subject: CaptureSubject) -> Option<NameShared>;
    /// Only for a dataset that the engine reads for a scan.
    fn write(
        &self,
        dataset: SnapshotDataset,
        original: &NativeProjection<'_>,
        beside: Beside<'_>,
        snapshot: &mut SnapshotDraft,
        measured: &mut OperationalEvidence,
    ) -> Result<WorkOfHours>;
    /// What each statement did, for a report that has it from a log. `None` for every other capture.
    fn logged_work(&self, original: &NativeProjection<'_>) -> Result<Option<LoggedWork>>;
    /// The facts of a capture that a look back shows as they were recorded. `None` for one that the host sums up.
    fn shown_as_recorded(&self, capture: &EvidenceCapture) -> Result<Option<Vec<EngineFact>>>;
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

static ENGINES: LazyLock<Vec<(EngineId, Box<dyn SavedCaptures>)>> = LazyLock::new(engine_captures);

/// For a question about a capture whose engine isn't known yet.
pub fn every_engine() -> impl Iterator<Item = &'static dyn SavedCaptures> {
    ENGINES.iter().map(|(_, captures)| &**captures)
}

/// The answers of one engine about its saved captures. An engine that Culprit has no code for has shared captures only.
pub fn captures_of(engine: &EngineId) -> &'static dyn SavedCaptures {
    ENGINES.iter().find(|(id, _)| id == engine).map_or(&SharedCaptures, |(_, captures)| &**captures)
}

/// Whether this engine may read from a source with this name. One that two engines claim belongs to neither.
pub(crate) fn permits_source(engine: &EngineId, source: &str) -> bool {
    ENGINES.iter().filter(|(_, captures)| captures.reserves(source)).all(|(owner, _)| owner == engine)
}

type Recorded<Own> = <Own as SavedScans<CollectionDescription, Observation>>::Recorded;
type FactCapture<'a, Own> = SavedCapture<'a, Own, CollectionDescription, Own>;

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

impl<Own: SavedScans<CollectionDescription, Observation>> Host<Own> {
    /// What the engine recorded about the read itself.
    pub(crate) fn recorded_scope<'a>(&self, source: &'a CollectionDescription) -> Option<&'a Own> {
        let SourceObservation::Snapshot { header: None, scope: Some(fact), .. } = &source.observation else {
            return None;
        };
        (self.fact)(fact)
    }

    /// For a capture that keeps nothing but the engine's own facts.
    fn write_facts(
        &self,
        explain: impl FnOnce(&FactCapture<'_, Own>) -> Result<ScanParts<Own, Recorded<Own>>>,
        original: &NativeProjection<'_>,
        beside: Beside<'_>,
        snapshot: &mut SnapshotDraft,
        measured: &mut OperationalEvidence,
    ) -> Result<()>
    where
        EngineFact: From<Own>,
        NativeSnapshotFacts: From<<Recorded<Own> as OwnParts>::Scan>,
        NativeIndexFacts: From<<Recorded<Own> as OwnParts>::Index> + Into<Option<<Recorded<Own> as OwnParts>::Index>>,
        NativeQueryCosts: From<<Recorded<Own> as OwnParts>::Costs>,
    {
        let source = original.source();
        let complete = original.is_read_complete();
        let capture = SavedCapture {
            identity: &original.original().capture,
            source,
            scope: None,
            settings: &snapshot.settings,
            statements: None,
            before: beside.before.map(|before| earlier(own_facts(before, self.fact)?, before)).transpose()?,
            rows: own_facts(original, self.fact)?,
            complete,
        };
        let parts = explain(&capture)?;
        write_parts(parts, source, &[], complete, snapshot, measured)
    }
}

/// The checks would read this capture if it were about one database, and none of them judges a whole server by it.
fn without_a_database<Read>(about_a_database: ScanUse<Read>) -> ScanUse<Read> {
    match about_a_database {
        ScanUse::Read(_) | ScanUse::Shared => ScanUse::EvidenceOnly(EvidenceUse::SharedResource),
        other @ (ScanUse::EvidenceOnly(_) | ScanUse::AwaitsCheck(_) | ScanUse::NotCollected) => other,
    }
}

/// What no collector reads, on any engine.
fn never_saved(capability: Capability) -> Option<OnlyLive> {
    (capability == Capability::QueryLog).then_some(OnlyLive::ApplicationLog)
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

    fn supplies(&self, _: SavedSource<NativeDataset>) -> &'static [Source] {
        &[]
    }

    fn only_live(&self, capability: Capability) -> Option<OnlyLive> {
        never_saved(capability)
    }

    fn index_reads(&self) -> Option<SavedIndexReads> {
        None
    }

    fn rows(&self, _: SavedSource<NativeDataset>, _: CaptureSubject) -> RowsBySource {
        RowsBySource::new()
    }

    fn files(&self, _: &NativeProjection<'_>) -> Result<Option<resources::Pressure>> {
        Ok(None)
    }

    fn limits(&self, _: CaptureSubject) -> Option<ReadLimits> {
        None
    }

    fn shared_waits(&self, _: CaptureSubject) -> Option<NameShared> {
        None
    }

    fn write(
        &self,
        _dataset: SnapshotDataset,
        _original: &NativeProjection<'_>,
        _beside: Beside<'_>,
        _snapshot: &mut SnapshotDraft,
        _measured: &mut OperationalEvidence,
    ) -> Result<WorkOfHours> {
        Err(locate_error!(invalid()))
    }

    fn logged_work(&self, _: &NativeProjection<'_>) -> Result<Option<LoggedWork>> {
        Ok(None)
    }

    fn shown_as_recorded(&self, _: &EvidenceCapture) -> Result<Option<Vec<EngineFact>>> {
        Ok(None)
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

/// What this kind of capture can supply to the checks of its engine. Its rows can lack some of it.
pub fn supplied(
    engine: Engine,
    source: SavedSource<NativeDataset>,
    subject: CaptureSubject,
) -> (Captured, BTreeSet<Capability>) {
    let captures = captures_of(&engine.id());
    let own = captures.supplies(source);
    let mut kind: &[&'static str] = &[];
    let mut names: Vec<_> = own.iter().map(|source| source.name).collect();
    names.extend(captures.rows(source, subject).iter().map(|(name, _)| *name));
    let mut delivered: BTreeSet<_> = own.iter().flat_map(|source| source.delivers).copied().collect();
    let sources = crate::own_policies(&engine.id()).sources;
    match source {
        SavedSource::QueryHistory | SavedSource::Snapshot(SnapshotDataset::StatementCounters) => {
            names.push(sources::WORKLOAD);
            delivered.extend(sources.history_delivers(sources.retained_plans.is_some()));
        }
        SavedSource::Snapshot(dataset) => {
            kind = canonical_sources(&dataset);
            delivered.extend(catalog_delivers(&dataset, engine.tables_dataset_proves_statistics_coverage()));
            let has_reads = dataset == SnapshotDataset::Indexes && captures.index_reads().is_some();
            delivered.extend(has_reads.then_some(Capability::IndexUsage));
        }
        SavedSource::DeadlockHistory => names.push(sources::DEADLOCKS),
        SavedSource::ResourceHistory | SavedSource::Activity => {}
    }
    let plan_cache = crate::own_policies(&engine.id()).evidence.plan_cache_source;
    (Captured::new(kind, names.into_iter().map(SourceId::from_static), plan_cache), delivered)
}

/// A check that needs what a catalog would have shown says why only a part of it was read.
pub(super) fn explain_missing(
    engine: Engine,
    target: &CollectionTarget,
    left_out: &[(SnapshotDataset, LocalizedText)],
    missing: &mut [MissingCapability],
) {
    let Some(subject) = CaptureSubject::of(target) else { return };
    for (dataset, why) in left_out {
        let (_, shows) = supplied(engine, SavedSource::Snapshot(*dataset), subject);
        missing.iter_mut().filter(|one| shows.contains(&one.capability)).for_each(|one| one.reason = why.clone());
    }
}

/// What the checks do with this capture. `None` for what Culprit writes about itself.
pub(crate) fn use_in_scan(source: &CollectionDescription) -> Option<ScanUse<()>> {
    let saved = SavedSource::of(source.observation.collection())?;
    let subject = CaptureSubject::of(&source.target)?;
    Some(captures_of(&source.target.engine()).use_in_scan(saved, subject))
}

/// Whether the checks read a query history of the same database beside this capture: for the texts of the statements that
/// it names, or for who used a storage that was slow.
pub fn reads_a_history<'a>(
    source: &CollectionDescription,
    open: impl FnOnce() -> Result<NativeProjection<'a>>,
) -> bool {
    let saved = SavedSource::of(source.observation.collection()).zip(CaptureSubject::of(&source.target));
    let captures = captures_of(&source.target.engine());
    saved.is_some_and(|(saved, subject)| captures.needs_statements(saved, subject)) || has_slow_files(source, open)
}

/// Whether the storage in this capture was slow and the statements that were counted can say who used it. Only a capture of
/// files is opened for this. If nobody can explain it, its own analysis says so.
pub fn has_slow_files<'a>(source: &CollectionDescription, open: impl FnOnce() -> Result<NativeProjection<'a>>) -> bool {
    let captures = captures_of(&source.target.engine());
    let has_files = source.observation.snapshot().is_some_and(|header| header.dataset == SnapshotDataset::Operational);
    let files = || captures.files(&open()?);
    has_files && files().is_ok_and(|files| files.is_some_and(|files| asks_for_statements(&files)))
}

/// Whether the reports of this engine show its statements with the plans that the server kept. Elsewhere such a capture
/// answers a question about one statement.
pub fn shows_kept_plans(source: &CollectionDescription) -> bool {
    crate::engines::statement_report(&source.target.engine()).is_some_and(|report| report.kept_plans().is_some())
}

/// What this engine declares about which of its saved catalogs are of one database. `catalog::qualify` decides with it.
pub fn catalog_policy(engine: Engine) -> culprit_protocol::synthesis_catalog::CatalogPolicy {
    captures_of(&engine.id()).catalog_policy()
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
    Self: RowRules + CatalogRules,
    EngineFact: From<Own>,
    Recorded<Own>: OwnParts,
    NativeSnapshotFacts: From<<Recorded<Own> as OwnParts>::Scan>,
    NativeIndexFacts: From<<Recorded<Own> as OwnParts>::Index> + Into<Option<<Recorded<Own> as OwnParts>::Index>>,
    NativeQueryCosts: From<<Recorded<Own> as OwnParts>::Costs>,
{
    fn use_in_scan(&self, source: SavedSource<NativeDataset>, subject: CaptureSubject) -> ScanUse<()> {
        self.answer(source, subject).map(|_| ())
    }

    fn needs_statements(&self, source: SavedSource<NativeDataset>, subject: CaptureSubject) -> bool {
        matches!(self.answer(source, subject), ScanUse::Read(ScanRead::WithStatements(_)))
    }

    fn supplies(&self, source: SavedSource<NativeDataset>) -> &'static [Source] {
        source.try_map_native(self.dataset).map_or(&[], Own::supplies)
    }

    fn only_live(&self, capability: Capability) -> Option<OnlyLive> {
        never_saved(capability).or_else(|| Own::only_live(capability))
    }

    fn index_reads(&self) -> Option<SavedIndexReads> {
        Own::index_reads()
    }

    fn rows(&self, source: SavedSource<NativeDataset>, subject: CaptureSubject) -> RowsBySource {
        source.try_map_native(self.dataset).map_or_else(RowsBySource::new, |source| Own::rows(source, subject))
    }

    fn files(&self, original: &NativeProjection<'_>) -> Result<Option<resources::Pressure>> {
        let source = original.source();
        let Some(subject) = CaptureSubject::of(&source.target) else { return Ok(None) };
        let operational = SavedSource::Snapshot(SnapshotDataset::Operational);
        let ScanUse::Read(ScanRead::Rows(explain)) = self.answer(operational, subject) else { return Ok(None) };
        let capture = SavedCapture {
            identity: &original.original().capture,
            source,
            scope: self.recorded_scope(source),
            settings: &[],
            statements: None,
            before: None,
            rows: CapturedRows::<Observation>::verified_points(original)?,
            complete: original.is_read_complete(),
        };
        Ok(explain(&capture)?.pressure)
    }

    fn limits(&self, subject: CaptureSubject) -> Option<ReadLimits> {
        match self.answer(SavedSource::ResourceHistory, subject) {
            ScanUse::Read(ScanRead::Limits(read)) => Some(read),
            _ => None,
        }
    }

    fn shared_waits(&self, subject: CaptureSubject) -> Option<NameShared> {
        match self.answer(SavedSource::Activity, subject) {
            ScanUse::Read(ScanRead::SharedWaits(name)) => Some(name),
            _ => None,
        }
    }

    fn write(
        &self,
        dataset: SnapshotDataset,
        original: &NativeProjection<'_>,
        beside: Beside<'_>,
        snapshot: &mut SnapshotDraft,
        measured: &mut OperationalEvidence,
    ) -> Result<WorkOfHours> {
        let subject = CaptureSubject::of(&original.source().target).ok_or_else(|| locate_error!(invalid()))?;
        let ScanUse::Read(read) = self.answer(SavedSource::Snapshot(dataset), subject) else {
            return Err(locate_error!(invalid()));
        };
        for &capability in self.supplies(SavedSource::Snapshot(dataset)).iter().flat_map(|source| source.delivers) {
            snapshot.server.deliver(capability);
        }
        match read {
            ScanRead::Rows(explain) | ScanRead::WithStatements(explain) => {
                let source = original.source();
                let scope = self.recorded_scope(source);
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
                let mut parts = explain(&capture)?;
                let (sampled, logged) = (parts.sampled.take(), parts.logged.take());
                write_parts(parts, source, &capture.rows, complete, snapshot, measured)?;
                snapshot.settings = settings;
                let samples = sampled.map(|sampled| add_up_samples(original, beside, &sampled, measured));
                Ok(WorkOfHours { samples: samples.transpose()?, logged })
            }
            ScanRead::Facts(explain) => {
                self.write_facts(explain, original, beside, snapshot, measured)?;
                Ok(WorkOfHours::default())
            }
            ScanRead::Themselves(rows, explain) => {
                self.write_facts(|capture| explain(rows, capture), original, beside, snapshot, measured)?;
                Ok(WorkOfHours::default())
            }
            ScanRead::Waits(explain) => {
                write_waits(explain, original, snapshot, measured)?;
                Ok(WorkOfHours::default())
            }
            ScanRead::Copies(explain) => {
                let copies = |original| copies(original, self.fact, explain);
                write_copies(copies(original)?, beside.before.map(copies).transpose()?, original, snapshot, measured)?;
                Ok(WorkOfHours::default())
            }
            // Neither is a snapshot of something. See `write_limits` and `crowds::read`.
            ScanRead::Limits(_) | ScanRead::SharedWaits(_) => Err(locate_error!(invalid())),
        }
    }

    fn logged_work(&self, original: &NativeProjection<'_>) -> Result<Option<LoggedWork>> {
        let source = original.source();
        let kind = source.observation.snapshot().map(|header| SavedSource::Snapshot(header.dataset));
        let Some((kind, subject)) = kind.zip(CaptureSubject::of(&source.target)) else { return Ok(None) };
        let ScanUse::Read(ScanRead::Rows(explain)) = self.answer(kind, subject) else { return Ok(None) };
        let capture = SavedCapture {
            identity: &original.original().capture,
            source,
            scope: self.recorded_scope(source),
            settings: &[],
            statements: None,
            before: None,
            rows: CapturedRows::<Observation>::verified_points(original)?,
            complete: original.is_read_complete(),
        };
        Ok(explain(&capture)?.logged)
    }

    fn shown_as_recorded(&self, capture: &EvidenceCapture) -> Result<Option<Vec<EngineFact>>> {
        let source = capture.source();
        let header = source.observation.snapshot().filter(|header| header.dataset.stream() == OPERATIONAL);
        let Some(dataset) = header.and_then(|header| header.dataset.try_map_native(self.dataset)) else {
            return Ok(None);
        };
        let rows = capture.records().iter().enumerate().map(|(position, record)| {
            let row = record.row().record.operational().ok_or_else(|| locate_error!(invalid()))?;
            Ok((position, row))
        });
        let capture = SavedCapture {
            identity: capture.capture(),
            source,
            scope: self.recorded_scope(source),
            settings: &[],
            statements: None,
            before: None,
            rows: rows.collect::<Result<_>>()?,
            complete: capture.is_read_complete(),
        };
        let facts = Own::shown_as_recorded(dataset, &capture)?;
        Ok(facts.map(|facts| facts.into_iter().map(EngineFact::from).collect()))
    }
}

/// Adds what the samples of this capture say to the hours before. A finding is about an hour that is over, so the capture
/// can have no sample of its statement any more. Its reading then stands for it.
fn add_up_samples(
    original: &NativeProjection<'_>,
    beside: Beside<'_>,
    sampled: &ActiveSamples,
    measured: &mut OperationalEvidence,
) -> Result<SeenSamples> {
    let saved = beside.earlier.map_or(&[][..], |earlier| &earlier.hours);
    let seen = see_samples(&read_of(original)?, sampled, saved)?;
    for hour in &seen.unusual {
        let of_it = sampled.statements.iter().find(|statement| statement.id == hour.statement);
        let rows = of_it.map_or(std::slice::from_ref(&sampled.row), |statement| &statement.rows);
        for &position in rows {
            measured.record_subject(subject_key(&hour.statement).to_owned(), position);
        }
    }
    Ok(seen)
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

#[cfg_attr(
    not(engine_answers = "every"),
    expect(unreachable_code, reason = "EngineFact is uninhabited in a host without native engines.")
)]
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
    NativeIndexFacts: From<<Recorded<Own> as OwnParts>::Index> + Into<Option<<Recorded<Own> as OwnParts>::Index>>,
    NativeQueryCosts: From<<Recorded<Own> as OwnParts>::Costs>,
{
    let ScanParts {
        sources,
        pressure,
        counts_connections,
        spaces,
        sequences,
        suggested_indexes,
        upkeep,
        deadlocks,
        facts,
        observed,
        workload,
        statements,
        recorded,
        catalog,
        measured: selected,
        about,
        about_the_database,
        about_the_server,
        about_a_check,
        sampled: _, // See `add_up_samples`.
        logged: _,  // See `hour_of_log`.
    } = parts;
    let (as_read, explained) = match sources {
        ScanSources::AsRead => (true, Vec::new()),
        ScanSources::AsReadAnd(outcomes) => (true, outcomes),
        ScanSources::Explained(outcomes) => (false, outcomes),
    };
    if as_read {
        let header = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
        let names = rows.iter().map(|(_, row)| row.source.as_str());
        record_sources(&mut snapshot.sources, &header.sources, names, complete)?;
    }
    for outcome in explained {
        RetainedCoverage::record(&mut snapshot.sources, outcome);
    }
    if let Some(base) = pressure {
        snapshot.pressure.get_or_insert_with(Pressure::default).base = base;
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
    let observed = observed
        .into_iter()
        .map(|seen| Observation::new(seen.source, seen.scope, ObservationBody::Engine(seen.fact.into())));
    snapshot.observations.extend(observed);
    if let Some(MeasuredWorkload { workload, costs }) = workload {
        let native = WorkloadNative::of_costs(&workload, costs)?;
        snapshot.set_portable_workload(Some(workload), native)?;
    }
    measured.record_statements(statements);
    if recorded.is_some() {
        snapshot.native = recorded.map(Into::into);
    }
    if let Some(edit) = catalog {
        edit(snapshot);
    }
    if let Some(reading) = upkeep {
        snapshot.posture_or_insert_default()?.record(reading);
        RetainedCoverage::record_posture(&mut snapshot.sources)?;
    }
    if let Some(counted) = deadlocks {
        snapshot.deadlocks = Some(counted.report);
        measured.record_subject(culprit_checks::deadlocks::COUNTER_KEY.to_owned(), counted.row);
    }
    record_rows(selected, measured);
    for (subject, position) in about {
        measured.record_subject(subject, position);
    }
    for (check, position) in about_a_check {
        measured.record_check(check, position);
    }
    let (name, rows) = match &source.target {
        CollectionTarget::Database(database) => (&database.database, about_the_database),
        CollectionTarget::Shared(server) => (&server.native.id, about_the_server),
        CollectionTarget::ConfiguredConnection(_) => return Ok(()),
    };
    for position in rows {
        measured.record_subject(name.clone(), position);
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
    let own = crate::engines::replication::policy(&snapshot.server.engine);
    let advice = own.map(|own| own.advice).unwrap_or_default();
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

/// Adds up how long each limit was reached. The result is what later captures of the same source don't have to read.
pub(crate) fn write_limits(
    original: &NativeProjection<'_>,
    captures: &dyn SavedCaptures,
    beside: Beside<'_>,
    snapshot: &mut SnapshotDraft,
    measured: &mut OperationalEvidence,
) -> Result<Vec<HourPage>> {
    let source = original.source();
    let header = source.observation.samples().ok_or_else(|| locate_error!(invalid()))?;
    let subject = CaptureSubject::of(&source.target).ok_or_else(|| locate_error!(invalid()))?;
    let explain = captures.limits(subject).ok_or_else(|| locate_error!(invalid()))?;
    let moment = |at: &str| UtcInstant::parse(at).map_err(|_| locate_error!(invalid()));
    let mut samples = Vec::new();
    let mut rows = BTreeMap::<String, Vec<(usize, f64)>>::new();
    for (position, row) in original.records().iter().enumerate() {
        let TelemetryRecord::ResourceSample(sample) = &row.row().record else { return Err(locate_error!(invalid())) };
        let sample = sample.measurement();
        let Some(limits) = explain(SampledUse { accounting: sample.data_io_accounting, metrics: &sample.metrics })
        else {
            continue;
        };
        for (limit, percent) in &limits.used {
            if let CauseSubject::Limit { limit, .. } = limit {
                rows.entry(limit.clone()).or_default().push((position, *percent));
            }
        }
        samples.push((moment(&sample.at)?, limits));
    }
    let saved = beside.earlier.map_or(&[][..], |earlier| &earlier.hours);
    let SeenLimits { pages, lately } = see_limits(&read_of(original)?, &moment(header.until())?, samples, saved)?;
    snapshot.pressure.get_or_insert_with(Pressure::default).base.limits = Some(lately);
    let complete = original.is_read_complete() && header.can_advance_history_window();
    let outcome = SourceState::Collected.recorded_outcome(SourceId::parse(&source.source)?, complete);
    RetainedCoverage::record(&mut snapshot.sources, outcome);
    for (limit, rows) in rows {
        for position in rows_at_limit(&rows) {
            measured.record_subject(limit.clone(), position);
        }
    }
    Ok(pages)
}

/// The server that the capture names, as a telemetry ID. Several databases can run on it.
pub fn server_of(source: &CollectionDescription) -> Result<Option<String>> {
    match &source.partition {
        SourcePartition::InstanceLocal { member: Some(member), .. } => member.telemetry_id().map(Some),
        SourcePartition::InstanceLocal { member: None, .. } | SourcePartition::Target => Ok(None),
    }
}

/// Under which name the numbers of a source go on from one read to the next. Only one copy of a database can be written
/// to, and what fills up there goes on filling up when another server takes over. A readable copy has numbers of its own.
pub fn series_of(source: &CollectionDescription) -> Result<String> {
    let takes_the_writes = source.observation.local_resource_writable().is_some_and(|(_, writable)| writable);
    let of_the_database = takes_the_writes && source.target.database().is_some();
    let partition = if of_the_database { &SourcePartition::Target } else { &source.partition };
    partition.logical_source_id(&source.target, &source.source)
}

/// How full the limits were that the same source read before.
pub(super) fn earlier_levels(
    original: &NativeProjection<'_>,
    earlier: Option<&EarlierPages>,
) -> Result<Option<EarlierLevels>> {
    earlier.map(|earlier| Ok(levels_before(&read_of(original)?, earlier))).transpose()
}

/// Where and when a capture was read, for the pages of the ledger. What a history says of its own IDs and of its
/// recording belongs to one interval of it.
pub(crate) fn read_of(original: &NativeProjection<'_>) -> Result<ReadInterval> {
    let source = original.source();
    Ok(ReadInterval {
        query_ids: QueryIdGeneration::InTarget,
        recording: IntervalRecording::Throughout,
        scope: source.target.telemetry_id()?,
        source: series_of(source)?,
        read_at: UtcInstant::parse(original.collected_until()).map_err(|_| locate_error!(invalid()))?,
        input: Digest::id(original.original()).map_err(|_| locate_error!(invalid()))?,
    })
}

/// The samples that reached the limit. A finding can also rest on what earlier captures measured, and then the newest
/// sample stands for this one.
fn rows_at_limit(rows: &[(usize, f64)]) -> Vec<usize> {
    let reached: Vec<_> =
        rows.iter().filter(|(_, percent)| limit_is_reached(*percent)).map(|&(position, _)| position).collect();
    if reached.is_empty() { rows.last().map(|&(position, _)| position).into_iter().collect() } else { reached }
}

fn record_rows(rows: Vec<MeasuredRow>, measured: &mut OperationalEvidence) {
    for (cause, position) in rows {
        measured.record(cause, position);
    }
}
