//! A saved capture as its engine sees it: the sources that it declares, the rows that are still here, and what the read
//! recorded about itself.

use crate::{
    CollectionStop, CollectionTarget, DatasetFields, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext,
    ObservedSample, StateSnapshotDescription,
    captured_snapshot::{CapturedSnapshotRead, HeaderSource, OperationalSource},
    own_rows::{
        EngineRow, FactOwner, KeptFact, Lends, OperationalCapture, OperationalWindowSource, SharedBody, StoredRow,
    },
    source_observation::CollectionSource,
};
use culprit_model::{
    Result, SourceContinuity, SourceOutcome, StateSourceCoverage, coverage::read_outcome,
    error_detail::DeliveryProblem, locate_error,
};
use std::collections::BTreeMap;

/// One row of the capture, with its envelope.
pub struct ReadRow<'a, Fact> {
    pub sample: ObservedSample<'a>,
    pub body: ReadBody<'a, Fact>,
    /// Its receipt in the capture, when the reader keeps one.
    pub receipt: Option<DiagnosticEvidenceRef>,
}

impl<'a, Fact> Clone for ReadRow<'a, Fact> {
    fn clone(&self) -> Self {
        Self { sample: self.sample, body: self.body, receipt: self.receipt.clone() }
    }
}

/// What a row holds: a fact of the engine, or a body that belongs to no engine.
pub enum ReadBody<'a, Fact> {
    Own(&'a Fact),
    Shared(SharedBody<'a>),
}

impl<'a, Fact> Copy for ReadBody<'a, Fact> {}
impl<'a, Fact> Clone for ReadBody<'a, Fact> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<'a, Fact> ReadRow<'a, Fact> {
    /// For a report that is only about facts of its engine. Any other row makes the capture a broken one.
    pub fn own(&self) -> Result<&'a Fact> {
        let ReadBody::Own(fact) = self.body else { return Err(locate_error!(broken())) };
        Ok(fact)
    }
}

impl<Fact> StoredRow for ReadRow<'_, Fact> {
    fn sample(&self) -> ObservedSample<'_> {
        self.sample
    }

    /// The host checks every row of a capture before it lends one.
    fn is_valid(&self) -> bool {
        true
    }

    fn shared_body(&self) -> Option<SharedBody<'_>> {
        if let ReadBody::Shared(body) = self.body { Some(body) } else { None }
    }
}

impl<Fact> Lends<Fact> for ReadRow<'_, Fact> {
    fn lend(&self) -> Option<&Fact> {
        if let ReadBody::Own(fact) = self.body { Some(fact) } else { None }
    }
}

impl<Fact: KeptFact> EngineRow for ReadRow<'_, Fact> {
    type Kept = Fact::Row;
}

/// A row as the host has it. Its envelope can be put together for the engine: not every stream of rows keeps one.
pub struct LentRow<'a, Fact> {
    pub sample: ObservedSample<'a>,
    /// `None` is a row that no report can be about.
    pub body: Option<ReadBody<'a, Fact>>,
    pub receipt: Option<DiagnosticEvidenceRef>,
}

impl<'a, Fact> LentRow<'a, Fact> {
    /// A row that keeps its envelope, with the engine's fact in it, if it has one.
    pub fn stored(row: &'a impl StoredRow, fact: Option<&'a Fact>) -> Self {
        let body = fact.map(ReadBody::Own).or_else(|| row.shared_body().map(ReadBody::Shared));
        Self { sample: row.sample(), body, receipt: None }
    }

    pub fn with_receipt(mut self, receipt: DiagnosticEvidenceRef) -> Self {
        self.receipt = Some(receipt);
        self
    }
}

/// A source with fewer rows than its read delivered.
#[derive(Clone, Copy, Debug)]
pub struct IncompleteSource<'a> {
    pub coverage: &'a StateSourceCoverage,
    pub kept: usize,
}

/// What is still here of the rows that the read delivered. How a read ended on the server is said by its coverage.
#[derive(Clone, Debug)]
pub enum Kept<'a> {
    Everything,
    /// Rows of these sources are missing.
    Without(Vec<IncompleteSource<'a>>),
    /// Every row that a source counted is here. Still, the archive can't prove that nothing else is missing.
    Unproven,
}

/// One saved capture, checked against its receipt. A report about some of its sources gets only what those delivered.
pub struct SavedRead<'a, Fact, Dataset, Source = ()> {
    pub context: NativeReadContext,
    /// Where the read itself ran, if the capture recorded that apart from the place that its rows are about.
    pub execution: Option<&'a NativeReadContext>,
    /// The original capture envelope, when the caller retains it alongside the narrowed read.
    pub description: Option<&'a Source>,
    /// What the read calls itself. Its `sources` can have names of their own.
    pub source: &'a str,
    pub capture: &'a DiagnosticCaptureRef,
    pub dataset: DatasetFields<Dataset>,
    pub continuity: &'a SourceContinuity,
    /// What the read recorded about itself, if it did.
    pub scope: Option<&'a Fact>,
    /// The sources that the report is about, in the order of the read. One without a row is among them.
    pub sources: Vec<&'a StateSourceCoverage>,
    /// Every source that the read declared. For a report about the whole capture, `sources` are the same ones.
    pub declared: &'a [StateSourceCoverage],
    /// How many rows the read delivered from all of them.
    pub records: u32,
    /// The rows of `sources` that are still here, in the order of the read.
    pub rows: Vec<ReadRow<'a, Fact>>,
    pub kept: Kept<'a>,
}

impl<'a, Fact, Dataset: Copy, Source> Clone for SavedRead<'a, Fact, Dataset, Source> {
    fn clone(&self) -> Self {
        Self {
            context: self.context.clone(),
            execution: self.execution,
            description: self.description,
            source: self.source,
            capture: self.capture,
            dataset: self.dataset,
            continuity: self.continuity,
            scope: self.scope,
            sources: self.sources.clone(),
            declared: self.declared,
            records: self.records,
            rows: self.rows.clone(),
            kept: self.kept.clone(),
        }
    }
}

impl<'a, Fact, Dataset, Source> OperationalWindowSource for SavedRead<'a, Fact, Dataset, Source> {
    fn opening_operational_window(&self) -> Option<(&CollectionTarget, &str)> {
        None
    }

    fn operational_capture(&self) -> Result<OperationalCapture<'_>> {
        if !matches!(self.dataset, DatasetFields::Operational)
            || matches!(self.context.target, CollectionTarget::ConfiguredConnection(_))
            || !self.context.is_valid()
        {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(OperationalCapture { target: &self.context.target, context: self.context.clone(), sources: self.declared })
    }
}

impl<'a, Fact, Dataset: Copy + 'a> SavedRead<'a, Fact, Dataset> {
    /// Lend a saved capture while erasing its envelope type to `()`.
    pub fn lend_plain<Source>(
        source: &'a Source,
        capture: &'a DiagnosticCaptureRef,
        scope: Option<&'a Fact>,
        rows: impl IntoIterator<Item = LentRow<'a, Fact>>,
        complete: bool,
        only: Option<&[&str]>,
    ) -> Result<Self>
    where
        Source: HeaderSource<NativeDataset = Dataset> + CollectionSource,
    {
        Ok(SavedRead::<Fact, Dataset, Source>::lend(source, capture, scope, rows, complete, only)?
            .without_description())
    }
}

impl<'a, Fact, Dataset: Copy + 'a, Source> SavedRead<'a, Fact, Dataset, Source> {
    /// The host's capture. It has checked the receipt, the owner and the place of each row. A row without a body that
    /// an engine can read refuses the capture.
    ///
    /// A report about `only` some sources doesn't depend on what the others delivered, and is refused by none of their
    /// rows. One that asked in vain says how the read ended.
    pub fn lend(
        source: &'a Source,
        capture: &'a DiagnosticCaptureRef,
        scope: Option<&'a Fact>,
        rows: impl IntoIterator<Item = LentRow<'a, Fact>>,
        complete: bool,
        only: Option<&[&str]>,
    ) -> Result<Self>
    where
        Source: HeaderSource<NativeDataset = Dataset> + CollectionSource,
    {
        let header = source.operational_header().ok_or_else(|| locate_error!(broken()))?;
        let wanted = |source: &str| only.is_none_or(|only| only.contains(&source));
        let sources: Vec<_> = header.sources.iter().filter(|coverage| wanted(&coverage.source)).collect();
        let declared = |source: &str| header.sources.iter().any(|coverage| coverage.source == source);
        let rows = rows
            .into_iter()
            // A row of a source that nobody declared is lent, and `kept` refuses the capture for it.
            .filter(|row| {
                let source = row.sample.source.as_str();
                wanted(source) || !declared(source)
            })
            .map(|LentRow { sample, body, receipt }| {
                Ok(ReadRow { sample, body: body.ok_or_else(|| locate_error!(broken()))?, receipt })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            context: source.operational_context()?,
            execution: source.execution_context(),
            description: Some(source),
            source: source.source_name(),
            capture,
            dataset: header.dataset,
            continuity: source.continuity(),
            scope,
            declared: &header.sources,
            records: header.records,
            kept: kept(&sources, &rows, complete)?,
            sources,
            rows,
        })
    }
}

impl<'a, Fact, Dataset: Copy, Source> SavedRead<'a, Fact, Dataset, Source> {
    pub fn without_description(&self) -> SavedRead<'a, Fact, Dataset, ()> {
        SavedRead {
            context: self.context.clone(),
            execution: self.execution,
            description: None,
            source: self.source,
            capture: self.capture,
            dataset: self.dataset,
            continuity: self.continuity,
            scope: self.scope,
            sources: self.sources.clone(),
            declared: self.declared,
            records: self.records,
            rows: self.rows.clone(),
            kept: self.kept.clone(),
        }
    }

    /// The same capture with the types of one engine. Another dataset, or a row or a scope of another engine, refuses
    /// it: nothing is left out.
    pub fn narrow<Own, Narrow>(
        &self,
        own: impl Fn(&'a Fact) -> Option<&'a Own>,
        dataset: DatasetFields<Narrow>,
    ) -> Result<SavedRead<'a, Own, Narrow, Source>>
    where
        Dataset: From<Narrow> + PartialEq,
        Narrow: Copy,
    {
        if !self.is_of(dataset) {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        let narrowed = |fact: &'a Fact| own(fact).ok_or_else(|| locate_error!(broken()));
        let rows = self.rows.iter().map(|row| {
            let body = match row.body {
                ReadBody::Own(fact) => ReadBody::Own(narrowed(fact)?),
                ReadBody::Shared(body) => ReadBody::Shared(body),
            };
            Ok(ReadRow { sample: row.sample, body, receipt: row.receipt.clone() })
        });
        Ok(SavedRead {
            context: self.context.clone(),
            execution: self.execution,
            description: self.description,
            source: self.source,
            capture: self.capture,
            dataset,
            continuity: self.continuity,
            scope: self.scope.map(narrowed).transpose()?,
            sources: self.sources.clone(),
            declared: self.declared,
            records: self.records,
            rows: rows.collect::<Result<_>>()?,
            kept: self.kept.clone(),
        })
    }
}

impl<'a, Fact, Dataset, Source> SavedRead<'a, Fact, Dataset, Source> {
    /// For a report that is about exactly one source.
    pub fn only_source(&self) -> Result<&'a StateSourceCoverage> {
        let [coverage] = self.sources[..] else { return Err(locate_error!(broken())) };
        Ok(coverage)
    }

    pub(super) fn is_of<Narrow: Copy>(&self, dataset: DatasetFields<Narrow>) -> bool
    where
        Dataset: From<Narrow> + PartialEq,
    {
        dataset.map_native(Dataset::from) == self.dataset
    }

    pub fn is_complete(&self) -> bool {
        matches!(self.kept, Kept::Everything)
    }

    /// The header as the read recorded it, for a scope that has to fit the whole of it.
    pub fn header(&self) -> StateSnapshotDescription<DatasetFields<Dataset>>
    where
        Dataset: Copy,
    {
        StateSnapshotDescription {
            dataset: self.dataset,
            observed_from: self.context.observed_from.clone(),
            observed_until: self.context.observed_until.clone(),
            records: self.records,
            sources: self.declared.to_vec(),
        }
    }

    /// How each source ended, in the order of the read.
    pub fn outcomes(&self) -> Result<Vec<SourceOutcome>> {
        let counts = counts(&self.sources, &self.rows)?;
        self.sources
            .iter()
            .map(|coverage| read_outcome(coverage, counts[coverage.source.as_str()], self.is_complete()))
            .collect()
    }

    /// For a report whose captures declare exactly one source.
    pub fn only_outcome(&self) -> Result<SourceOutcome> {
        let mut outcomes = self.outcomes()?;
        let only = outcomes.pop().filter(|_| outcomes.is_empty());
        only.ok_or_else(|| locate_error!(broken()))
    }
}

/// A whole capture that a scan keeps beside its own facts. Its engine explains it like one from the archive.
pub trait LendsRead<Own: FactOwner, Source = ()> {
    /// Refused if the capture is of another dataset or doesn't hold together.
    fn lend_read(&self, dataset: DatasetFields<Own::Dataset>) -> Result<SavedRead<'_, Own, Own::Dataset, Source>> {
        self.lend_sources(dataset, None)
    }

    /// The same for a report about `only` some sources of the capture.
    fn lend_sources(
        &self,
        dataset: DatasetFields<Own::Dataset>,
        only: Option<&[&str]>,
    ) -> Result<SavedRead<'_, Own, Own::Dataset, Source>>;
}

impl<Own, Source, Row> LendsRead<Own, Source> for CapturedSnapshotRead<Source, Row>
where
    Own: FactOwner,
    Source: OperationalSource<Row, NativeDataset: From<Own::Dataset> + PartialEq + Copy, Record: From<Row>>
        + CollectionSource
        + Lends<Own>,
    Row: StoredRow + Lends<Own> + Clone,
{
    fn lend_sources(
        &self,
        dataset: DatasetFields<Own::Dataset>,
        only: Option<&[&str]>,
    ) -> Result<SavedRead<'_, Own, Own::Dataset, Source>> {
        if !self.is_valid() {
            return Err(locate_error!(crate::invalid_page()));
        }
        let (source, capture) = (&self.description, &self.origin.capture);
        let rows = self.observations.iter().map(|row| LentRow::stored(row, row.lend()));
        SavedRead::lend(source, capture, source.lend(), rows, self.read_complete, only)?.narrow(Some, dataset)
    }
}

impl<Own, Source, Row> LendsRead<Own, ()> for CapturedSnapshotRead<Source, Row>
where
    Own: FactOwner,
    Source: OperationalSource<Row, NativeDataset: From<Own::Dataset> + PartialEq + Copy, Record: From<Row>>
        + CollectionSource
        + Lends<Own>,
    Row: StoredRow + Lends<Own> + Clone,
{
    fn lend_sources(
        &self,
        dataset: DatasetFields<Own::Dataset>,
        only: Option<&[&str]>,
    ) -> Result<SavedRead<'_, Own, Own::Dataset, ()>> {
        Ok(LendsRead::<Own, Source>::lend_sources(self, dataset, only)?.without_description())
    }
}

fn kept<'a, Fact>(sources: &[&'a StateSourceCoverage], rows: &[ReadRow<'a, Fact>], complete: bool) -> Result<Kept<'a>> {
    let counts = counts(sources, rows)?;
    let incomplete: Vec<_> = sources
        .iter()
        .map(|&coverage| IncompleteSource { coverage, kept: counts[coverage.source.as_str()] })
        .filter(|source| source.kept < source.coverage.records as usize)
        .collect();
    match (incomplete.is_empty(), complete) {
        (true, true) => Ok(Kept::Everything),
        (true, false) => Ok(Kept::Unproven),
        (false, false) => Ok(Kept::Without(incomplete)),
        // The archive says that nothing is missing, and something is.
        (false, true) => Err(locate_error!(broken())),
    }
}

/// How many rows each source has here. A row of a source that the read never declared belongs to another capture.
fn counts<'a, Fact>(
    sources: &[&'a StateSourceCoverage],
    rows: &[ReadRow<'_, Fact>],
) -> Result<BTreeMap<&'a str, usize>> {
    let mut counts: BTreeMap<_, _> = sources.iter().map(|coverage| (coverage.source.as_str(), 0)).collect();
    if counts.len() != sources.len() {
        return Err(locate_error!(broken()));
    }
    for row in rows {
        *counts.get_mut(row.sample.source.as_str()).ok_or_else(|| locate_error!(broken()))? += 1;
    }
    Ok(counts)
}

fn broken() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
