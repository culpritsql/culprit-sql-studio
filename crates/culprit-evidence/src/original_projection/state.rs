//! Qualify a retained snapshot once, preserving native source order and each source's original row order.
use super::{
    OriginalProjection, invalid,
    references::{ordered_stream, project_stream},
};
use crate::analytical::evidence::{EvidenceCapture, EvidenceDomain, EvidenceFamily};
use culprit_model::{
    DatabaseIdentity, ObservationBounds, Result, SharedResourceIdentity, SharedResourceKind,
    coverage::{SourceOutcome, SourceState, StateSourceCoverage, read_outcome},
    error_detail::DeliveryProblem,
    locate_error,
};
use culprit_protocol::captured_snapshot::{
    CapturedPopulation, CapturedSnapshotPosition, CapturedSource, VerifiedSnapshotRead, population::SourcePopulation,
};
use culprit_protocol::query_definitions::ObjectDefinitionRecord;
use culprit_protocol::{
    CollectionTarget, DiagnosticEvidenceRef, NativeRecordIdentity, RetainedRecord, SnapshotStreams,
    StateSnapshotDescription,
};
use std::collections::HashSet;

pub mod reports;

/// The native envelope selects the dataset and capture target.
pub trait SnapshotEnvelope {
    type Dataset: SnapshotStreams + PartialEq;

    fn snapshot(&self) -> Option<&StateSnapshotDescription<Self::Dataset>>;
    fn target(&self) -> &CollectionTarget;

    /// Header-only acquisitions still carry the dataset and scope's owner claims.
    fn sole_source(&self) -> Result<(&StateSnapshotDescription<Self::Dataset>, &StateSourceCoverage)>
    where
        Self: Sized + culprit_model::EngineOwners<culprit_model::EngineId>,
    {
        culprit_protocol::require_capture_owner(self, &self.target().engine()).map_err(|_| locate_error!(invalid()))?;
        let header = self.snapshot().ok_or_else(|| locate_error!(invalid()))?;
        let [coverage] = header.sources.as_slice() else { return Err(locate_error!(invalid())) };
        Ok((header, coverage))
    }

    /// The caller's admitted policy must be the one selected by the operation's roster.
    fn admitted_access(
        &self,
        owner: culprit_model::Engine,
        roster: &culprit_model::Roster,
    ) -> Result<culprit_model::engine_access::EngineAccess> {
        let access = culprit_model::engine_access::EngineAccess::admitted(owner);
        access.require_owner(self.target().engine())?;
        if !std::ptr::eq(owner.spec(), roster.require(&owner.id())?.spec()) {
            return Err(locate_error!(invalid()));
        }
        Ok(access)
    }
}

/// The concrete record owner identifies one native family and validates its payload.
pub trait SnapshotRow<Row: RetainedRecord>: Sized {
    const FAMILY: EvidenceFamily;

    fn source_name(&self) -> &str;
    fn member<'a>(source: &Row::Source, record: &'a Row) -> Option<&'a Self>;

    fn read<'a>(source: &Row::Source, record: &'a Row) -> Option<(&'a str, &'a Self)> {
        let row = Self::member(source, record)?;
        Some((row.source_name(), row))
    }
}

/// One declared source, including empty and unavailable sources. Rows borrow the authenticated capture.
pub struct CapturedRows<'a, T> {
    pub coverage: &'a StateSourceCoverage,
    target: &'a CollectionTarget,
    observed_from: &'a str,
    observed_until: &'a str,
    read_complete: bool,
    rows: Vec<&'a T>,
}

impl<'a, T> CapturedRows<'a, T> {
    pub fn new<D>(capture: &'a EvidenceCapture<D>, dataset: <D::Source as SnapshotEnvelope>::Dataset) -> Result<Self>
    where
        D: EvidenceDomain<Source: SnapshotEnvelope>,
        T: SnapshotRow<D::Row>,
    {
        let mut sources = Self::sources(capture, dataset)?;
        if sources.len() != 1 {
            return Err(locate_error!(invalid()));
        }
        sources.pop().ok_or_else(|| locate_error!(invalid()))
    }

    /// Select a declared source only after checking every sibling. An absent
    /// source is unsupported, while a declared source with no rows retains its coverage.
    pub fn selected<D>(
        capture: &'a EvidenceCapture<D>,
        dataset: <D::Source as SnapshotEnvelope>::Dataset,
        name: &str,
    ) -> Result<Self>
    where
        D: EvidenceDomain<Source: SnapshotEnvelope>,
        T: SnapshotRow<D::Row>,
    {
        Self::sources(capture, dataset)?
            .into_iter()
            .find(|group| group.coverage.source == name)
            .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())
    }

    /// Reject requests for the wrong scope, family or dataset before inspecting
    /// the row proofs of what may be a perfectly valid but unrelated capture.
    pub fn database_original<D>(
        capture: &'a EvidenceCapture<D>,
        dataset: <D::Source as SnapshotEnvelope>::Dataset,
    ) -> Result<OriginalProjection<'a, D::Row>>
    where
        D: EvidenceDomain<Source: SnapshotEnvelope>,
        T: SnapshotRow<D::Row>,
    {
        Self::declared_snapshot(capture, dataset)?;
        capture.source().target().database().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
        capture.verified_original()
    }

    /// Check the requested native family and dataset before selecting measurements.
    /// This header includes declared sources with missing or empty populations.
    pub fn declared_snapshot<D>(
        capture: &'a EvidenceCapture<D>,
        dataset: <D::Source as SnapshotEnvelope>::Dataset,
    ) -> Result<&'a StateSnapshotDescription<<D::Source as SnapshotEnvelope>::Dataset>>
    where
        D: EvidenceDomain<Source: SnapshotEnvelope>,
        T: SnapshotRow<D::Row>,
    {
        let source = capture.source();
        let native = source.snapshot().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
        if native.dataset != dataset
            || dataset.snapshot_streams().first() != Some(&T::FAMILY.stream())
            || !capture.families().contains(&T::FAMILY)
        {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        Ok(native)
    }

    pub fn sources<D>(
        capture: &'a EvidenceCapture<D>,
        dataset: <D::Source as SnapshotEnvelope>::Dataset,
    ) -> Result<Vec<Self>>
    where
        D: EvidenceDomain<Source: SnapshotEnvelope>,
        T: SnapshotRow<D::Row>,
    {
        let source = capture.source();
        let native = Self::declared_snapshot(capture, dataset)?;
        let records = capture.records().iter().map(|record| T::read(source, &record.row().record));
        Self::group(source.target(), native, records, capture.is_read_complete())
    }

    /// Reopen the same source populations when a projection already holds the original
    /// receipts. Restore stream order before splitting rows by their declared source.
    pub fn from_original<Row: RetainedRecord + 'a>(original: &'a OriginalProjection<'a, Row>) -> Result<Vec<Self>>
    where
        Row::Source: SnapshotEnvelope,
        T: SnapshotRow<Row>,
    {
        let source = original.source();
        let native = source.snapshot().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
        let rows = Self::verified_members(original, native, |_, origin, _| origin)?;
        Self::group(source.target(), native, rows.into_iter().map(Some), original.is_read_complete())
    }

    /// Operational reports use the same sole-source rule whether the body was
    /// already bound by a local reader or reconstructed from individual positions.
    pub fn from_single_read<S>(verified: &'a VerifiedSnapshotRead<S, T>) -> Result<Self>
    where
        S: SnapshotEnvelope + CapturedPopulation<T>,
    {
        let read = verified.as_read();
        let source = &read.description;
        let (native, coverage) = source.sole_source()?;
        Ok(Self::at_snapshot(source.target(), native, coverage, read.observations.iter().collect(), read.read_complete))
    }

    pub fn from_single_original<Row>(original: &'a OriginalProjection<'a, Row>) -> Result<Self>
    where
        Row: RetainedRecord + 'a,
        Row::Source: SnapshotEnvelope + CapturedPopulation<T, Record = Row>,
        T: SnapshotRow<Row>,
    {
        let source = original.source();
        let (native, coverage) = source.sole_source()?;
        let rows = Self::verified_rows(original, |_, _, _| ())?;
        let rows = rows.into_iter().map(|((), row)| row).collect();
        Ok(Self::at_snapshot(source.target(), native, coverage, rows, original.is_read_complete()))
    }

    /// Borrow the entire native population in its original order, with coverage for the named
    /// source. An interpreter must still see sibling rows to reject an incompatible population.
    pub fn verified_observations<Row>(
        original: &'a OriginalProjection<'a, Row>,
        name: &str,
    ) -> Result<(SourceOutcome, Vec<&'a T>)>
    where
        Row: RetainedRecord + 'a,
        Row::Source: SnapshotEnvelope + CapturedPopulation<T, Record = Row>,
        T: SnapshotRow<Row>,
    {
        let source = original.source();
        let native = source.snapshot().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
        let coverage =
            native.sources.iter().find(|entry| entry.source == name).ok_or_else(|| locate_error!(invalid()))?;
        let mut matching = 0;
        let entries = Self::verified_rows(original, |_, origin, _| {
            matching += usize::from(origin == name);
        })?;
        let outcome = read_outcome(coverage, matching, original.is_read_complete())?;
        Ok((outcome, entries.into_iter().map(|((), row)| row).collect()))
    }

    /// Keep each native observation with its exact receipt. A sorted or sparse
    /// population must never supply a row index in place of its original ordinal.
    pub fn verified_receipts<Row>(
        original: &'a OriginalProjection<'a, Row>,
    ) -> Result<Vec<(DiagnosticEvidenceRef, &'a T)>>
    where
        Row: RetainedRecord + 'a,
        Row::Source: SnapshotEnvelope + CapturedPopulation<T, Record = Row>,
        T: SnapshotRow<Row>,
    {
        Self::verified_rows(original, |_, _, receipt| receipt)
    }

    /// Keep the input position for measurements whose references are selected only
    /// after a finding exists. It indexes the supplied capture, never the sorted slice.
    pub fn verified_points<Row>(original: &'a OriginalProjection<'a, Row>) -> Result<Vec<(usize, &'a T)>>
    where
        Row: RetainedRecord + 'a,
        Row::Source: SnapshotEnvelope + CapturedPopulation<T, Record = Row>,
        T: SnapshotRow<Row>,
    {
        Self::verified_rows(original, |position, _, _| position)
    }

    /// Authenticate and admit the complete population once. Consumers retain only
    /// the kind of evidence they need and can release each other proof immediately.
    fn verified_rows<Row, Key>(
        original: &'a OriginalProjection<'a, Row>,
        key: impl FnMut(usize, &'a str, DiagnosticEvidenceRef) -> Key,
    ) -> Result<Vec<(Key, &'a T)>>
    where
        Row: RetainedRecord + 'a,
        Row::Source: SnapshotEnvelope + CapturedPopulation<T, Record = Row>,
        T: SnapshotRow<Row>,
    {
        let source = original.source();
        let native = source.snapshot().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
        let entries = Self::verified_members(original, native, key)?;
        let population = source.snapshot_population()?;
        if population.stream != T::FAMILY.stream() || population.rows != native.records {
            return Err(locate_error!(invalid()));
        }
        source.validate_population(entries.iter().map(|(_, row)| *row), original.is_read_complete())?;
        Ok(entries)
    }

    fn verified_members<Row: RetainedRecord + 'a, Key>(
        original: &'a OriginalProjection<'a, Row>,
        native: &StateSnapshotDescription<<Row::Source as SnapshotEnvelope>::Dataset>,
        mut key: impl FnMut(usize, &'a str, DiagnosticEvidenceRef) -> Key,
    ) -> Result<Vec<(Key, &'a T)>>
    where
        Row::Source: SnapshotEnvelope,
        T: SnapshotRow<Row>,
    {
        Self::require_snapshot(original, native)?;
        project_stream(original, T::FAMILY.stream(), native.records, |position, record, receipt| {
            let (origin, row) = T::read(original.source(), &record.record).ok_or_else(|| locate_error!(invalid()))?;
            Ok((key(position, origin, receipt), row))
        })
        .map_err(reports::invalid_receipt)
    }

    /// Select the declared dataset before replay. The reconstruction validates the full native
    /// population, including the sources and row keys of every retained sibling.
    pub fn reconstruct_selected<D>(
        capture: &'a EvidenceCapture<D>,
        dataset: <D::Source as SnapshotEnvelope>::Dataset,
    ) -> Result<VerifiedSnapshotRead<D::Source, T>>
    where
        D: EvidenceDomain,
        D::Source: SnapshotEnvelope + CapturedPopulation<T, Record = D::Row>,
        D::Row: From<T>,
        T: SnapshotRow<D::Row> + Clone,
    {
        super::references::validate_capture(capture)?;
        Self::declared_snapshot(capture, dataset)?;
        CapturedRows::<T>::reconstruct(&capture.verified_original()?)
    }

    /// Reconstruct an owned snapshot for native consumers that must retain it. Sparse selections
    /// preserve their original positions and can never change the declared stream population.
    pub fn reconstruct<Row>(original: &'a OriginalProjection<'a, Row>) -> Result<VerifiedSnapshotRead<Row::Source, T>>
    where
        Row: RetainedRecord + From<T> + 'a,
        Row::Source: SnapshotEnvelope + CapturedPopulation<T, Record = Row> + Clone,
        T: SnapshotRow<Row> + Clone,
    {
        let source = original.source();
        let native = source.snapshot().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
        Self::require_snapshot(original, native)?;
        let selected = ordered_stream(original, T::FAMILY.stream())?;
        let mut positions = Vec::with_capacity(selected.len());
        let mut observations = Vec::with_capacity(selected.len());
        for (_, record) in selected {
            let row = T::member(source, &record.row().record).ok_or_else(|| locate_error!(invalid()))?;
            positions.push(CapturedSnapshotPosition {
                row_ordinal: record.row_ordinal(),
                payload_sha256: record.native_payload_sha256().into(),
            });
            observations.push(row.clone());
        }
        VerifiedSnapshotRead::captured(
            source.clone(),
            original.original().clone(),
            positions,
            observations,
            original.is_read_complete(),
        )
    }

    fn require_snapshot<Row: RetainedRecord + 'a>(
        original: &'a OriginalProjection<'a, Row>,
        native: &StateSnapshotDescription<<Row::Source as SnapshotEnvelope>::Dataset>,
    ) -> Result<()>
    where
        Row::Source: SnapshotEnvelope,
        T: SnapshotRow<Row>,
    {
        let stream = T::FAMILY.stream();
        if native.dataset.snapshot_streams().first() != Some(&stream)
            || !original.selected_streams().any(|selected| selected == stream)
        {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        if original.streams.as_slice() != [(stream, native.records)]
            || original.records().iter().any(|record| record.row().record.stream() != stream)
        {
            return Err(locate_error!(invalid()));
        }
        Ok(())
    }

    fn group<Dataset: SnapshotStreams>(
        target: &'a CollectionTarget,
        native: &'a StateSnapshotDescription<Dataset>,
        records: impl Iterator<Item = Option<(&'a str, &'a T)>>,
        read_complete: bool,
    ) -> Result<Vec<Self>> {
        if !target.is_valid() || !native.is_valid() {
            return Err(locate_error!(invalid()));
        }
        let grouped = by_source(&native.sources, records)?;
        Ok(native
            .sources
            .iter()
            .zip(grouped)
            .map(|(coverage, rows)| Self::at_snapshot(target, native, coverage, rows, read_complete))
            .collect())
    }

    fn at_snapshot<Dataset>(
        target: &'a CollectionTarget,
        native: &'a StateSnapshotDescription<Dataset>,
        coverage: &'a StateSourceCoverage,
        rows: Vec<&'a T>,
        read_complete: bool,
    ) -> Self {
        Self {
            coverage,
            rows,
            target,
            observed_from: &native.observed_from,
            observed_until: &native.observed_until,
            read_complete,
        }
    }

    pub fn shared(&self, kinds: &[SharedResourceKind]) -> Result<&'a SharedResourceIdentity> {
        let CollectionTarget::Shared(resource) = self.target else {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        };
        if !kinds.contains(&resource.kind) {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        Ok(resource)
    }

    pub fn database(&self) -> Result<&'a DatabaseIdentity> {
        self.target.database().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())
    }

    pub fn bounds(&self) -> Result<ObservationBounds> {
        ObservationBounds::new(self.observed_from, self.observed_until).ok_or_else(|| locate_error!(invalid()))
    }

    pub fn rows(&self) -> &[&'a T] {
        &self.rows
    }

    pub fn into_rows(self) -> Vec<&'a T> {
        self.rows
    }

    /// A focused aggregate keeps its one native row or an independent gap, never a selected prefix.
    pub fn single_row(&self) -> Result<Option<&'a T>> {
        match (self.coverage.records, self.rows.as_slice()) {
            (0, []) => Ok(None),
            (1, []) if !self.read_complete => Ok(None),
            (1, [row]) => Ok(Some(*row)),
            _ => Err(locate_error!(invalid())),
        }
    }

    /// The only addressable point of a focused answer is its original singleton.
    pub fn focused_point(&self, position: usize) -> Result<&'a T> {
        if position != 0 {
            return Err(locate_error!(invalid()));
        }
        self.single_row()?.ok_or_else(|| locate_error!(invalid()))
    }

    /// Keep a declared empty or unavailable source, but never attribute it
    /// to a database without a database target and a valid observation clock.
    pub fn database_outcome(&self) -> Result<SourceOutcome> {
        self.database()?;
        self.bounds()?;
        self.outcome()
    }

    /// Keep source coverage in declaration order and records in their original
    /// positions. Grouping by source must never renumber an archive receipt.
    pub fn bind_database_records<D, Input>(
        capture: &'a EvidenceCapture<D>,
        dataset: <D::Source as SnapshotEnvelope>::Dataset,
        mut bind: impl FnMut(DiagnosticEvidenceRef, &'a D::Row) -> Result<Input>,
    ) -> Result<(Vec<SourceOutcome>, Vec<Input>)>
    where
        D: EvidenceDomain<Source: SnapshotEnvelope>,
        T: SnapshotRow<D::Row>,
    {
        super::references::validate_capture(capture)?;
        let sources = Self::sources(capture, dataset)?.iter().map(Self::database_outcome).collect::<Result<_>>()?;
        let rows = capture
            .records()
            .iter()
            .map(|record| {
                let reference = super::references::from_record(capture, record)?;
                bind(reference, &record.row().record)
            })
            .collect::<Result<_>>()?;
        Ok((sources, rows))
    }

    pub fn outcome(&self) -> Result<SourceOutcome> {
        read_outcome(self.coverage, self.rows.len(), self.read_complete)
    }
}

impl<'a, Fact> CapturedRows<'a, ObjectDefinitionRecord<Fact>> {
    /// Each definition key occurs once per declared source. A partial read
    /// keeps its native coverage and never borrows a sibling source's rows.
    pub fn bind_definitions<D, Input>(
        capture: &'a EvidenceCapture<D>,
        dataset: <D::Source as SnapshotEnvelope>::Dataset,
        mut bind: impl FnMut(&'a ObjectDefinitionRecord<Fact>, &D::Source) -> Result<Input>,
    ) -> Result<(Vec<SourceOutcome>, Vec<Input>)>
    where
        D: EvidenceDomain<Source: SnapshotEnvelope>,
        ObjectDefinitionRecord<Fact>: SnapshotRow<D::Row>,
    {
        let inputs = Self::sources(capture, dataset)?;
        let mut keys = HashSet::new();
        let mut definitions = Vec::new();
        let mut sources = Vec::with_capacity(inputs.len());
        for input in inputs {
            sources.push(input.database_outcome()?);
            for definition in input.into_rows() {
                if !keys.insert((&definition.source, &definition.key)) {
                    return Err(locate_error!(invalid()));
                }
                definitions.push(bind(definition, capture.source()).map_err(|_| locate_error!(invalid()))?);
            }
        }
        Ok((sources, definitions))
    }
}

/// Complete population is stronger than successful delivery. Each native identity
/// must occupy one position in its own declared source, including for multi-source catalogs.
pub fn complete_catalog<Row: RetainedRecord>(original: &OriginalProjection<'_, Row>) -> bool
where
    Row::Source: SnapshotEnvelope,
{
    let state = original.source().snapshot().map(|native| native.coverage_state());
    matches!(state, Some(Ok(SourceState::Collected | SourceState::Empty))) && delivered_sources(original).is_some()
}

/// What a capture says about its sources, if every row that they count arrived and belongs to one of them. A source
/// that wasn't read in full is among them.
pub(super) fn delivered_sources<'a, Row: RetainedRecord>(
    original: &OriginalProjection<'a, Row>,
) -> Option<&'a [StateSourceCoverage]>
where
    Row::Source: SnapshotEnvelope,
{
    let native = original.source().snapshot().filter(|native| native.is_valid())?;
    let &stream = native.dataset.snapshot_streams().first()?;
    if !original.is_read_complete()
        || original.captured_rows(stream) != Some(native.records)
        || original.records().len() != native.records as usize
    {
        return None;
    }
    let mut population = SourcePopulation::new(&native.sources).ok()?;
    let mut seen = HashSet::with_capacity(original.records().len());
    let mut rows = original.records().iter();
    let all_belong = rows.all(|row| {
        let identity = row.row().record.native_identity();
        let source = match &identity {
            NativeRecordIdentity::Operational { source, .. }
            | NativeRecordIdentity::ObjectDefinition { source, .. }
            | NativeRecordIdentity::Setting { source, .. } => source,
            _ => return false,
        };
        identity.stream() == stream && population.claim(source).is_ok() && seen.insert(identity)
    });
    all_belong.then_some(native.sources.as_slice())
}

/// Project native coverage in declaration order. A gap may lower a collected
/// source to partial. It cannot turn a refusal into a measurement.
pub fn record_sources<'a>(
    sources: &mut Vec<SourceOutcome>,
    coverage: &[StateSourceCoverage],
    observations: impl IntoIterator<Item = &'a str>,
    read_complete: bool,
) -> Result<()> {
    let mut population = SourcePopulation::new(coverage)?;
    for source in observations {
        population.claim(source)?;
    }
    for (entry, count) in population.into_source_counts() {
        let outcome = read_outcome(entry, count, read_complete)?;
        super::coverage::RetainedCoverage::record(sources, outcome);
    }
    Ok(())
}

fn by_source<'a, T>(
    sources: &[StateSourceCoverage],
    rows: impl Iterator<Item = Option<(&'a str, &'a T)>>,
) -> Result<Vec<Vec<&'a T>>> {
    let mut population = SourcePopulation::new(sources)?;
    let mut groups = vec![Vec::new(); sources.len()];
    for row in rows {
        let (source, sample) = row.ok_or_else(|| locate_error!(invalid()))?;
        let position = population.claim(source)?;
        groups[position].push(sample);
    }
    Ok(groups)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interleaved_rows_keep_their_declared_groups_and_native_order_including_empty_sources() {
        let sources = [
            StateSourceCoverage::collected("b".into(), 2),
            StateSourceCoverage::collected("empty".into(), 0),
            StateSourceCoverage::collected("a".into(), 2),
        ];
        let rows = [("a", &4), ("b", &3), ("a", &2), ("b", &1)];
        let grouped = by_source(&sources, rows.into_iter().map(Some)).unwrap();
        assert_eq!(grouped, [vec![&3, &1], vec![], vec![&4, &2]]);
    }

    #[test]
    fn a_read_gap_cannot_hide_ambiguous_or_over_budget_source_declarations() {
        let maximum = culprit_protocol::CollectionBudget::upper_limits().max_snapshot_rows;
        let first = StateSourceCoverage::collected("measured".into(), maximum);
        let empty = StateSourceCoverage::collected("empty".into(), 0);
        let mut outcomes = Vec::new();
        record_sources(&mut outcomes, &[first.clone(), empty.clone()], [], false).unwrap();
        assert_eq!(outcomes.len(), 2);
        let before = outcomes.clone();
        let other = StateSourceCoverage::collected("other".into(), 1);
        for invalid in [[empty.clone(), empty], [first, other]] {
            assert!(record_sources(&mut outcomes, &invalid, [], false).is_err());
            assert_eq!(outcomes, before);
        }
    }

    #[test]
    fn one_recovered_row_of_a_larger_population_cannot_be_a_focused_point() {
        let target = CollectionTarget::Database(DatabaseIdentity::server(
            culprit_model::EngineId::from_static("test-owner"),
            "inventory",
            "host",
            1234,
            None,
        ));
        let point = 7;
        let select = |declared, present: bool, read_complete| {
            let coverage = StateSourceCoverage::observed("measured".into(), declared, true);
            CapturedRows {
                coverage: &coverage,
                target: &target,
                observed_from: "2020-01-01T00:00:00Z",
                observed_until: "2020-01-01T00:00:01Z",
                read_complete,
                rows: present.then_some(&point).into_iter().collect(),
            }
            .single_row()
            .map(|value| value.copied())
        };
        assert_eq!(select(1, true, true).unwrap(), Some(point));
        assert_eq!(select(1, false, false).unwrap(), None);
        assert_eq!(select(0, false, true).unwrap(), None);
        assert!(select(2, true, false).is_err());
        assert!(select(2, false, false).is_err());
        assert!(select(1, false, true).is_err());
        assert!(select(0, true, false).is_err());
    }

    #[test]
    fn operational_coverage_preserves_unavailable_sources_and_rejects_foreign_rows() {
        let coverage = [
            StateSourceCoverage::collected("measured".into(), 1),
            StateSourceCoverage::unavailable("denied".into(), culprit_model::ErrorCode::PermissionDenied, None),
        ];
        let mut sources = Vec::new();
        record_sources(&mut sources, &coverage, std::iter::empty(), false).unwrap();
        assert_eq!(sources[0].state, SourceState::Partial);
        assert!(sources[0].reason.is_some());
        assert_eq!(sources[1].state, SourceState::Unavailable);
        record_sources(&mut sources, &coverage, ["measured"], true).unwrap();
        assert_eq!(sources.len(), 2);
        assert_eq!(sources[0].state, SourceState::Collected);
        assert!(sources[0].reason.is_none());
        assert_eq!(sources[1].state, SourceState::Unavailable);
        for extra in ["denied", "measured", "foreign"] {
            assert!(record_sources(&mut sources, &coverage, ["measured", extra], true).is_err());
        }
    }

    #[test]
    fn total_count_cannot_substitute_for_source_membership_or_a_valid_row() {
        let sources = [StateSourceCoverage::collected("a".into(), 1), StateSourceCoverage::collected("b".into(), 1)];
        for last in [Some(("a", &2)), Some(("other", &2)), None] {
            assert!(by_source(&sources, [Some(("a", &1)), last].into_iter()).is_err());
        }
    }
}
