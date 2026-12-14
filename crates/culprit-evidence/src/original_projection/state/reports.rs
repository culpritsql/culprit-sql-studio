//! A registered report selects the same native population for local and archive replay.
//! Receipts stay with the reader. The interpreter borrows just the original evidence.
use super::{CapturedRows, SnapshotEnvelope, SnapshotRow, invalid};
use crate::analytical::evidence::{EvidenceCapture, EvidenceDomain};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{
    ExportedRecord,
    captured_snapshot::{CapturedPopulation, CapturedSnapshotRead, CapturedSource},
    collected_analysis::CollectedResourceAnalysis,
};

/// A malformed native row is a receipt inconsistency, not a missing source.
pub fn invalid_receipt(cause: culprit_model::Error) -> culprit_model::Error {
    super::super::remap_integrity(&cause, |error| locate_error!(error))
}

pub struct SnapshotEvidence<'a, Source, Row> {
    pub source: &'a Source,
    pub observations: &'a [&'a Row],
    pub read_complete: bool,
}

impl<'a, S: CapturedSource + SnapshotEnvelope, T: SnapshotRow<S::Record>> SnapshotEvidence<'a, S, T> {
    /// A shared capture can carry many sources. The declared coverage and rows
    /// must come from the same source, even if its entire body is missing.
    pub fn selected(&self, name: &str) -> Result<CapturedRows<'a, T>> {
        let header = self.source.snapshot().ok_or_else(|| locate_error!(invalid()))?;
        let coverage = header
            .sources
            .iter()
            .find(|source| source.source == name)
            .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
        let rows = self.observations.iter().copied().filter(|row| row.source_name() == name).collect();
        Ok(CapturedRows::at_snapshot(self.source.target(), header, coverage, rows, self.read_complete))
    }
}

#[derive(Clone, Copy)]
pub enum SnapshotSources {
    Sole,
    SoleDatabase,
    All,
}

impl SnapshotSources {
    fn check(self, source: &impl SnapshotEnvelope, count: usize) -> Result<()> {
        if count == 0 || !matches!(self, Self::All) && count != 1 {
            return Err(locate_error!(invalid()));
        }
        if matches!(self, Self::SoleDatabase) && source.target().database().is_none() {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        Ok(())
    }

    /// The local reader has already validated this read, its dataset and its owner.
    pub fn interpret_local<S, T, Report>(
        self,
        read: &CapturedSnapshotRead<S, T>,
        interpret: impl FnOnce(SnapshotEvidence<'_, S, T>) -> Result<Report>,
    ) -> Result<Report>
    where
        S: SnapshotEnvelope + CapturedPopulation<T>,
    {
        let header = read.description.snapshot().ok_or_else(|| locate_error!(invalid()))?;
        self.check(&read.description, header.sources.len())?;
        let rows = read.observations.iter().collect::<Vec<_>>();
        interpret(SnapshotEvidence {
            source: &read.description,
            observations: &rows,
            read_complete: read.read_complete,
        })
    }
}

impl<D: EvidenceDomain> EvidenceCapture<D>
where
    D::Source: SnapshotEnvelope,
{
    /// One focused database request may have no row, a missing row or its
    /// original singleton. A partial selection of a wider population is invalid.
    pub fn focused_database_rows<T: SnapshotRow<D::Row>>(
        &self,
        dataset: <D::Source as SnapshotEnvelope>::Dataset,
    ) -> Result<&[T]> {
        crate::original_projection::references::validate_capture(self)?;
        let input = CapturedRows::<T>::new(self, dataset)?;
        input.database()?;
        culprit_protocol::require_capture_owner(self.source(), &self.source().target().engine())
            .map_err(invalid_receipt)?;
        Ok(match input.single_row()? {
            Some(row) => std::slice::from_ref(row),
            None => &[],
        })
    }

    /// The report and a composition using this point must see the same
    /// membership and independent read-completeness flag.
    pub fn focused_database_report<T: SnapshotRow<D::Row>, Report>(
        &self,
        dataset: <D::Source as SnapshotEnvelope>::Dataset,
        interpret: impl FnOnce(&D::Source, &[T], bool) -> Result<Report>,
    ) -> Result<CollectedResourceAnalysis<D::Source, ExportedRecord<D::Row>, Report>> {
        let rows = self.focused_database_rows(dataset)?;
        let report = interpret(self.source(), rows, self.is_read_complete()).map_err(invalid_receipt)?;
        Ok(self.with_report(report))
    }

    /// Check the selected stream, declared source count, and every native row before
    /// interpretation. Partial populations keep their original coverage and read gaps.
    pub fn snapshot_report<T, Report>(
        &self,
        datasets: &[<D::Source as SnapshotEnvelope>::Dataset],
        sources: SnapshotSources,
        interpret: impl FnOnce(SnapshotEvidence<'_, D::Source, T>) -> Result<Report>,
    ) -> Result<CollectedResourceAnalysis<D::Source, ExportedRecord<D::Row>, Report>>
    where
        D::Source: CapturedPopulation<T, Record = D::Row>,
        <D::Source as SnapshotEnvelope>::Dataset: Copy,
        T: SnapshotRow<D::Row>,
    {
        let source = self.source();
        let dataset = source
            .snapshot()
            .map(|header| header.dataset)
            .filter(|dataset| datasets.contains(dataset))
            .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
        let mut selected = CapturedRows::<T>::sources(self, dataset)?;
        culprit_protocol::require_capture_owner(source, &source.target().engine()).map_err(invalid_receipt)?;
        sources.check(source, selected.len())?;
        let rows = match selected.as_mut_slice() {
            [single] => std::mem::take(&mut single.rows),
            _ => selected.into_iter().flat_map(CapturedRows::into_rows).collect(),
        };
        source.validate_population(rows.iter().copied(), self.is_read_complete()).map_err(invalid_receipt)?;
        let report =
            interpret(SnapshotEvidence { source, observations: &rows, read_complete: self.is_read_complete() })?;
        Ok(self.with_report(report))
    }
}
