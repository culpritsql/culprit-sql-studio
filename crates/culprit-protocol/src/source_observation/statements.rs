//! A streamed counter has only a lower time bound. Completed reads bind the complete
//! native clock and population before a point can participate in comparisons.
use super::{CollectionSource, SnapshotProof, SourceObservation};
use crate::{
    CountedStatements, DatasetFields, PagedCaptureHeader, ShownStatements, SourcePartition, StatementCounterRead,
    StatementCounterSample, StatementCounterSnapshot, StatementObservation, StatementPoint, StatementPopulation,
    invalid_page, query_definitions::DefinitionSource,
};
use culprit_model::{Result, UtcInstant, time::ObservationBounds};
use std::borrow::Cow;

impl<D, Settings, Profile, Activity, Blocking, Scope, Fact: SnapshotProof<DatasetFields<D>>>
    SourceObservation<
        DatasetFields<D>,
        Settings,
        Profile,
        crate::request_work::FocusedRequestResult<Activity>,
        Blocking,
        Scope,
        Fact,
    >
{
    pub fn accepts_statement_counter(
        source: &impl CollectionSource<Observation = Self>,
        sample: &StatementCounterSample,
    ) -> bool {
        sample.is_valid()
            && Self::accepts_statements(source, &sample.observed_at, |partition, owner_qualified| {
                sample.matches_partition(partition, owner_qualified)
            })
    }

    /// The statements that a record of this source lists. None if one of them can't be from it.
    pub fn listed_statements<'a>(
        source: &impl CollectionSource<Observation = Self>,
        record: &'a impl StatementObservation,
    ) -> Option<Vec<StatementPoint<'a>>> {
        let CountedStatements::Listed(points) = record.counted_statements()? else { return None };
        points.iter().all(|point| Self::accepts_statement_counter(source, point.sample())).then_some(points)
    }

    pub fn accepts_statement_population(
        source: &impl CollectionSource<Observation = Self>,
        all: &StatementPopulation,
    ) -> bool {
        all.is_valid()
            && Self::accepts_statements(source, &all.observed_at, |partition, owner_qualified| {
                all.matches_partition(partition, owner_qualified)
            })
    }

    /// Whether the IDs are of this read. That its counters list the same statements shows only with all records.
    pub fn accepts_shown_statements(
        source: &(impl CollectionSource<Observation = Self> + DefinitionSource),
        shown: &ShownStatements,
    ) -> Result<bool> {
        let dataset = match source.observation() {
            Self::PagedSnapshot { snapshot, .. } => &snapshot.dataset,
            Self::Snapshot { snapshot, .. } => &snapshot.dataset,
            _ => return Ok(false),
        };
        let DatasetFields::StatementCounters = dataset else { return Ok(false) };
        if !shown.is_valid() {
            return Ok(false);
        }
        for definition in &shown.definitions {
            if !definition.matches_source(source)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn accepts_statements(
        source: &impl CollectionSource<Observation = Self>,
        observed_at: &UtcInstant,
        matches_partition: impl Fn(&SourcePartition, bool) -> bool,
    ) -> bool {
        let (target, partition) = source.target_partition();
        if target.database().is_none() {
            return false;
        }
        let observation = source.observation();
        match observation {
            Self::PagedSnapshot {
                snapshot,
                header: None | Some(PagedCaptureHeader::Acquisition { .. } | PagedCaptureHeader::SourceRead(_)),
                scope: None,
            } => {
                matches!(snapshot.dataset, DatasetFields::StatementCounters)
                    && snapshot.is_valid()
                    && source.partition_is_consistent()
                    && ObservationBounds::new(&snapshot.observed_from, observed_at.as_str()).is_some()
                    && matches_partition(partition, partition.is_qualified())
            }
            Self::Snapshot { snapshot, .. } if matches!(snapshot.dataset, DatasetFields::StatementCounters) => {
                Self::snapshot_read_context(source).is_ok_and(|context| {
                    snapshot.observation_bounds().is_some_and(|bounds| bounds.contains(observed_at.as_str()))
                        && matches_partition(&context.partition, context.has_qualified_local_owner())
                })
            }
            _ => false,
        }
    }

    /// Keep a missing or foreign point visible to admission. Filtering it out would turn
    /// malformed evidence into a legitimate gap on a partial read.
    pub fn statement_counter_read<'a, Row: StatementObservation + 'a>(
        source: &'a impl CollectionSource<Observation = Self>,
        rows: impl ExactSizeIterator<Item = Option<&'a Row>>,
        read_complete: bool,
    ) -> Result<StatementCounterRead<'a>>
    where
        Self: 'a,
    {
        let observation = source.observation();
        let snapshot = observation.snapshot().ok_or_else(invalid_page)?;
        let [coverage] = snapshot.sources.as_slice() else { return Err(invalid_page()) };
        if !matches!(snapshot.dataset, DatasetFields::StatementCounters) {
            return Err(invalid_page());
        }
        let context = match observation.snapshot_acquisition_context() {
            Some(context) if snapshot.is_valid() && source.partition_is_consistent() => Cow::Borrowed(context),
            Some(_) => return Err(invalid_page()),
            None => Cow::Owned(Self::snapshot_read_context(source)?),
        };
        let statements = rows.map(|row| row?.counted_statements());
        StatementCounterRead::admit(&coverage.source, Some(context), coverage, statements, read_complete)
    }

    pub fn statement_counter_snapshot<Row: StatementObservation>(
        source: &impl CollectionSource<Observation = Self>,
        observations: Vec<Row>,
    ) -> Result<StatementCounterSnapshot<Row>> {
        let read = Self::statement_counter_read(source, observations.iter().map(Some), false)?;
        Ok(StatementCounterSnapshot {
            source: read.coverage().source.clone(),
            context: read.context().cloned().map(Box::new),
            coverage: read.coverage().clone(),
            observations,
        })
    }
}
