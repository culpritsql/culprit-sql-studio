//! Ask the engine of a capture which rows it may hold.
use super::{
    CollectionDescription, NativeDataset, ObjectDefinitionFact, SessionNativeContext, SnapshotCaptureHeader,
    SnapshotDataset, SourceObservation, SourceReadQuestion, TelemetryRecord, require_rule,
};
use crate::{
    Observation, ObservationBody,
    blocking::NativeLockEvidence,
    facts::{EngineFact, ask},
    retained_synthesis::collected_evidence::{
        captures_of,
        own::{Host, SharedCaptures, permits_source},
    },
};
use culprit_model::{
    Result,
    error_detail::{CollectionStop, DeliveryProblem},
    locate_error,
};
use culprit_protocol::{
    CapturedRange, CollectionTarget, NativeReadContext, ObservedSample, SampleHistoryHeader, SourcePartition,
    WarehousePrimary,
    own_cached_statements::{OwnDefinition, StatementRow},
    own_rows::{
        Answered, BareRead, CatalogEntry, HostRow, HostSource, Lends, LendsMut, OperationalCapture,
        OperationalWindowSource, OwnRows, RowFits, RowSource, RowView, RowsOf, SharedBody, StoredRow,
        operational_capture,
    },
    redact::{ReadNames, ShareRead},
    saved_scan::SavedScans,
};

impl OperationalWindowSource for CollectionDescription {
    fn opening_operational_window(&self) -> Option<(&CollectionTarget, &str)> {
        self.partition_is_consistent()
            .then(|| self.observation.opening_operational_window())
            .flatten()
            .map(|from| (&self.target, from))
    }

    fn operational_capture(&self) -> Result<OperationalCapture<'_>> {
        operational_capture(self)
    }
}

impl RowSource<Observation> for CollectionDescription {
    fn is_bare(&self) -> bool {
        matches!(self.observation, SourceObservation::Snapshot { header: None, scope: None, .. })
    }

    fn bare_read(&self) -> Option<BareRead<'_, NativeDataset>> {
        match &self.observation {
            SourceObservation::Snapshot { snapshot, header: None, scope: None } if snapshot.is_valid() => {
                let sources = snapshot.sources.iter().map(|coverage| coverage.source.as_str()).collect();
                Some(BareRead { dataset: snapshot.dataset, sources })
            }
            SourceObservation::PagedSnapshot { snapshot, header: None, scope: None } if snapshot.is_valid() => {
                let sources = snapshot.sources.iter().map(String::as_str).collect();
                Some(BareRead { dataset: snapshot.dataset, sources })
            }
            _ => None,
        }
    }

    fn read_context(&self) -> Result<NativeReadContext> {
        self.source_read_context()
    }
}

impl StoredRow for Observation {
    fn sample(&self) -> ObservedSample<'_> {
        self.observed_sample()
    }

    fn is_valid(&self) -> bool {
        self.is_valid()
    }

    fn shared_body(&self) -> Option<SharedBody<'_>> {
        match &self.body {
            ObservationBody::CounterSet(set) => Some(SharedBody::Counters(set)),
            ObservationBody::CatalogCounters(point) => Some(SharedBody::Catalog(point)),
            ObservationBody::CounterSample(gauge) => Some(SharedBody::Gauge(gauge)),
            ObservationBody::RuntimeDistribution(point) => Some(SharedBody::RuntimeDistribution(point)),
            _ => None,
        }
    }
}

impl HostRow for Observation {
    type Session = SessionNativeContext;
    type Lock = NativeLockEvidence;
    type Source = CollectionDescription;

    fn rename(&mut self, key: String) {
        self.key = key;
    }
}

impl StatementRow for TelemetryRecord {
    type Row = Observation;
    type Fact = EngineFact;

    fn measured(&self) -> Option<&Observation> {
        if let Self::Operational(row) = self { Some(row) } else { None }
    }

    fn own_definition(&self) -> Option<OwnDefinition<'_, EngineFact>> {
        let Self::ObjectDefinition(row) = self else { return None };
        let ObjectDefinitionFact::Engine(fact) = &row.fact else { return None };
        Some(OwnDefinition { source: &row.source, key: &row.key, fact })
    }
}

impl ShareRead for CollectionDescription {
    fn names_mut(&mut self) -> Option<ReadNames<'_>> {
        let SourceObservation::Snapshot {
            snapshot,
            header: None | Some(SnapshotCaptureHeader::LocalResource { .. }),
            scope: None,
        } = &mut self.observation
        else {
            return None;
        };
        Some(ReadNames {
            target: &mut self.target,
            partition: &mut self.partition,
            source: &mut self.source,
            sources: &mut snapshot.sources,
        })
    }
}

impl HostSource for CollectionDescription {
    type Row = Observation;

    fn covers_request(&self) -> bool {
        self.observation.covers_request()
    }

    fn captured_range(&self) -> Result<CapturedRange> {
        self.captured_range()
    }
}

impl<Own> Lends<Own> for Observation
where
    EngineFact: Lends<Own>,
{
    fn lend(&self) -> Option<&Own> {
        self.body.engine_fact()?.lend()
    }
}

impl<Own> LendsMut<Own> for Observation
where
    EngineFact: LendsMut<Own>,
{
    fn lend_mut(&mut self) -> Option<&mut Own> {
        self.body.engine_fact_mut()?.lend_mut()
    }
}

impl CollectionDescription {
    /// What the read recorded about itself, unless it answered a question of its own.
    pub fn recorded_scope(&self) -> Option<&EngineFact> {
        match &self.observation {
            SourceObservation::Snapshot { header: None, scope: Some(scope), .. }
            | SourceObservation::SampleHistory {
                header: SampleHistoryHeader::BoundedSource { .. },
                scope: Some(scope),
            } => Some(scope),
            _ => None,
        }
    }
}

impl<Own> Lends<Own> for CollectionDescription
where
    EngineFact: Lends<Own>,
{
    fn lend(&self) -> Option<&Own> {
        self.recorded_scope()?.lend()
    }
}

/// An engine's answers about its rows, without the type of its facts.
pub trait RowRules: Send + Sync {
    /// Whether only this engine reads from a source with this name.
    fn reserves(&self, source: &str) -> bool;
    /// What the engine wants of the read itself, before any of its rows.
    fn check_read(&self, source: &CollectionDescription) -> Result<()>;
    /// Whether a read that recorded this scope may hold the row.
    fn scope_holds(&self, scope: &EngineFact, source: &CollectionDescription, row: &Observation) -> Result<bool>;
    fn plain_read_holds(
        &self,
        dataset: SnapshotDataset,
        source: &CollectionDescription,
        row: &Observation,
    ) -> Result<RowFits>;
    /// Whether a read may hold this setting or definition.
    fn entry_fits(&self, source: &CollectionDescription, entry: CatalogEntry<'_>) -> Result<RowFits>;
    /// Only for a question that names the rows of its answer.
    fn answer_holds(
        &self,
        question: SourceReadQuestion,
        source: &CollectionDescription,
        row: &Observation,
    ) -> Result<bool>;
    /// The primary archive capture kind that this capture serves as a companion to, if any.
    fn companion_primary(&self, source: &CollectionDescription) -> Option<WarehousePrimary>;
}

impl<Own> RowRules for Host<Own>
where
    Own: SavedScans<CollectionDescription, Observation> + OwnRows<CollectionDescription, Observation>,
{
    fn reserves(&self, source: &str) -> bool {
        Own::reserves(source)
    }

    fn entry_fits(&self, source: &CollectionDescription, entry: CatalogEntry<'_>) -> Result<RowFits> {
        Own::entry_fits(source, entry)
    }

    fn check_read(&self, source: &CollectionDescription) -> Result<()> {
        Own::check_read(source, self.recorded_scope(source))
    }

    fn scope_holds(&self, scope: &EngineFact, source: &CollectionDescription, row: &Observation) -> Result<bool> {
        (self.fact)(scope).map_or(Ok(false), |own| own.scope_holds(source, self.view(row)))
    }

    fn plain_read_holds(
        &self,
        dataset: SnapshotDataset,
        source: &CollectionDescription,
        row: &Observation,
    ) -> Result<RowFits> {
        // This engine has no such dataset, so none of its rules can answer.
        let dataset = dataset.try_map_native(self.dataset).ok_or_else(|| {
            locate_error!(CollectionStop::InvalidPage.error(), "telemetry.export.operational_dataset_engine_matches")
        })?;
        Own::row_fits(source, RowsOf::Dataset(dataset), self.view(row))
    }

    fn answer_holds(
        &self,
        question: SourceReadQuestion,
        source: &CollectionDescription,
        row: &Observation,
    ) -> Result<bool> {
        let (Some(asked), Some((_, header))) =
            ((self.question)(question), SourceObservation::bound_read_snapshot(source, question))
        else {
            return Ok(false);
        };
        let single = SourceObservation::bound_read_point(source, question).map(|(_, state)| state);
        let answer = Answered { execution: &header.execution, single };
        Ok(Own::row_fits(source, RowsOf::Question(asked, answer), self.view(row))? == RowFits::Yes)
    }

    fn companion_primary(&self, source: &CollectionDescription) -> Option<WarehousePrimary> {
        Own::companion_primary(source, self.recorded_scope(source))
    }
}

/// Which reads of an engine reach one member of a server or a shared resource. An engine without such reads accepts none
/// and asks for no proof.
pub trait MemberRules {
    fn reads_one_member(&self, dataset: SnapshotDataset) -> bool;
    fn names_member(&self, dataset: SnapshotDataset, target: &CollectionTarget, partition: &SourcePartition) -> bool;
    fn needs_authority(&self, target: &CollectionTarget) -> bool;
    fn needs_history_scope(&self, source: &str) -> bool;
    fn keeps_failures_without_member(
        &self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
    ) -> bool;
}

impl<Own: SavedScans<CollectionDescription, Observation>> MemberRules for Host<Own> {
    fn reads_one_member(&self, dataset: SnapshotDataset) -> bool {
        Own::MEMBER_READS.is_some_and(|reads| dataset.try_map_native(self.dataset).is_some_and(reads.of_one_member))
    }

    fn names_member(&self, dataset: SnapshotDataset, target: &CollectionTarget, partition: &SourcePartition) -> bool {
        Own::MEMBER_READS.is_some_and(|reads| {
            let own = dataset.try_map_native(self.dataset);
            own.is_some_and(|dataset| (reads.names_member)(dataset, target, partition))
        })
    }

    fn needs_authority(&self, target: &CollectionTarget) -> bool {
        Own::MEMBER_READS.is_some_and(|reads| (reads.needs_authority)(target))
    }

    fn needs_history_scope(&self, source: &str) -> bool {
        Own::MEMBER_READS.is_some_and(|reads| (reads.needs_history_scope)(source))
    }

    fn keeps_failures_without_member(
        &self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
    ) -> bool {
        Own::MEMBER_READS.is_some_and(|reads| (reads.keeps_failures_without_member)(target, partition, source))
    }
}

impl MemberRules for SharedCaptures {
    fn reads_one_member(&self, _: SnapshotDataset) -> bool {
        false
    }

    fn names_member(&self, _: SnapshotDataset, _: &CollectionTarget, _: &SourcePartition) -> bool {
        false
    }

    fn needs_authority(&self, _: &CollectionTarget) -> bool {
        false
    }

    fn needs_history_scope(&self, _: &str) -> bool {
        false
    }

    fn keeps_failures_without_member(&self, _: &CollectionTarget, _: &SourcePartition, _: &str) -> bool {
        false
    }
}

impl<Own: SavedScans<CollectionDescription, Observation>> Host<Own> {
    #[cfg_attr(
        not(engine_answers = "every"),
        expect(dead_code, reason = "The generic native adapter has no callers in a host without native engines.")
    )]
    fn view<'a>(&self, row: &'a Observation) -> RowView<'a, Own, Observation> {
        RowView { own: row.body.engine_fact().and_then(self.fact), row }
    }
}

/// An engine that Culprit has no code for. It has shared rows only.
impl RowRules for SharedCaptures {
    fn reserves(&self, _: &str) -> bool {
        false
    }

    fn entry_fits(&self, _: &CollectionDescription, _: CatalogEntry<'_>) -> Result<RowFits> {
        Ok(RowFits::NoRule)
    }

    fn check_read(&self, _: &CollectionDescription) -> Result<()> {
        Ok(())
    }

    fn scope_holds(&self, _: &EngineFact, _: &CollectionDescription, _: &Observation) -> Result<bool> {
        Ok(false)
    }

    fn plain_read_holds(&self, _: SnapshotDataset, _: &CollectionDescription, _: &Observation) -> Result<RowFits> {
        Ok(RowFits::NoRule)
    }

    fn answer_holds(&self, _: SourceReadQuestion, _: &CollectionDescription, _: &Observation) -> Result<bool> {
        Ok(false)
    }

    fn companion_primary(&self, _: &CollectionDescription) -> Option<WarehousePrimary> {
        None
    }
}

/// The name of a source can belong to one engine alone. No other engine's capture may use it.
pub(super) fn require_permitted_source(source: &CollectionDescription) -> Result<()> {
    require_rule(permits_source(&source.target.engine(), &source.source), || {
        locate_error!(DeliveryProblem::Integrity.error(), "telemetry.export.source_belongs_to_engine")
    })
}

/// What has to hold for a capture before any of its rows.
pub fn check_read(source: &CollectionDescription) -> Result<()> {
    require_permitted_source(source)?;
    captures_of(&source.target.engine()).check_read(source)
}

pub(super) fn require_entry(source: &CollectionDescription, entry: CatalogEntry<'_>) -> Result<()> {
    require_rule(captures_of(&source.target.engine()).entry_fits(source, entry)? != RowFits::No, || {
        locate_error!(CollectionStop::InvalidPage.error(), "telemetry.export.catalog_entry_matches")
    })
}

/// Some facts can only come from one dataset, though their stream carries several.
pub(super) fn require_own_dataset(fact: &EngineFact, _observed: Option<SnapshotDataset>) -> Result<()> {
    #[cfg(engine_answers = "every")]
    fn only_from<Own>(own: &Own) -> Option<SnapshotDataset>
    where
        Own: OwnRows<CollectionDescription, Observation>,
        NativeDataset: From<<Own as culprit_protocol::own_rows::FactOwner>::Dataset>,
    {
        own.only_from().map(|dataset| dataset.map_native(NativeDataset::from))
    }
    ask!(every, fact, |fact| {
        let required = only_from(fact);
        require_rule(required.is_none() || required == _observed, || {
            locate_error!(CollectionStop::InvalidPage.error(), "telemetry.replay.catalog_dataset_matches")
        })
    })
}

/// What the archive says about a complete row.
#[cfg(test)]
pub(crate) fn archive_admits(row: &Observation, source: &CollectionDescription) -> bool {
    let rules = crate::retained_synthesis::collected_evidence::captures_of(&source.target.engine());
    super::export::validate_operational(row, source, rules).is_ok()
}

/// What the archive says about an engine's own row in a capture, whatever engine the row comes from.
#[cfg(test)]
pub(crate) fn capture_holds(fact: EngineFact, source: &CollectionDescription) -> bool {
    capture_holds_body(ObservationBody::Engine(fact), source)
}

/// The same for any row.
#[cfg(test)]
pub(crate) fn capture_holds_body(body: ObservationBody, source: &CollectionDescription) -> bool {
    let row = Observation::new(source.source.clone(), culprit_model::MeasurementScope::Database, body);
    let rules = crate::retained_synthesis::collected_evidence::captures_of(&source.target.engine());
    match &source.observation {
        SourceObservation::Snapshot { header: None, scope: Some(scope), .. } => rules.scope_holds(scope, source, &row),
        _ => super::unscoped_operational_row_fits(&row, source, rules),
    }
    .is_ok_and(|fits| fits)
}
