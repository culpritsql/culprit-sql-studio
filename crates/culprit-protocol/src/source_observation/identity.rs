//! Capture ranges and row identities share the observed population, focus and partition.
use super::{
    BlockingReceipt, CollectionSource, DiagnosticScopeKey, RequestReceipt, SampleScope, SnapshotProof,
    SourceObservation, range::ObservationRange,
};
use crate::{
    ActivitySnapshotDescription, CAPTURE_SCOPE_DOMAIN, CapturedRange, CollectionTarget, DatasetFields,
    NativeDatasetRules, SourcePartition, TelemetryRange, TelemetryStream, captured_snapshot::CapturedStreamRows,
};
use culprit_model::{CaptureIdentity, OriginalDigest, Result};
use serde::Serialize;

mod record;
pub use record::RecordKey;

impl<D: NativeDatasetRules, Settings, Profile, Request, Blocking, Scope, Fact>
    SourceObservation<DatasetFields<D>, Settings, Profile, Request, Blocking, Scope, Fact>
{
    /// Only activity and single-state snapshots declare one physical row population.
    pub fn declared_population(&self) -> Option<CapturedStreamRows> {
        match self {
            Self::Activity { snapshot, .. } => {
                Some(CapturedStreamRows { stream: TelemetryStream::ActivityObservations, rows: snapshot.observations })
            }
            Self::Snapshot { snapshot, .. } => {
                Some(CapturedStreamRows { stream: snapshot.dataset.stream(), rows: snapshot.records })
            }
            _ => None,
        }
    }
}

impl<Dataset, Settings, Profile, Request, Blocking, Scope, Fact>
    SourceObservation<Dataset, Settings, Profile, Request, Blocking, Scope, Fact>
where
    Fact: SampleScope + SnapshotProof<Dataset>,
    Blocking: BlockingReceipt,
    Request: RequestReceipt<Dataset, Profile>,
    Scope: DiagnosticScopeKey,
{
    /// Reject malformed or unqualified historical records before native owner admission.
    pub fn check_export_partition(
        source: &impl CollectionSource<Observation = Self>,
        stream: TelemetryStream,
    ) -> Result<()> {
        let (target, partition) = source.target_partition();
        if source.observation().has_conflicting_scope()
            || !partition.is_valid_for(target)
            || !partition.is_qualified_for(target)
                && matches!(
                    stream,
                    TelemetryStream::QueryDefinitions
                        | TelemetryStream::PlanDefinitions
                        | TelemetryStream::QueryRuntime
                        | TelemetryStream::QueryWaits
                        | TelemetryStream::ResourceSamples
                        | TelemetryStream::DeadlockEvents
                )
        {
            return Err(invalid_source_partition());
        }
        Ok(())
    }

    /// Native acquisition checks follow the owner walk and precede normalization.
    pub fn check_export_acquisition(source: &impl CollectionSource<Observation = Self>) -> Result<()> {
        source.partition_is_consistent().then_some(()).ok_or_else(invalid_source_partition)
    }

    pub fn scoped_id(
        source: &impl CollectionSource<Observation = Self>,
        domain: &str,
        identity: &impl Serialize,
    ) -> Result<String> {
        Self::identity(source)?.scoped_id(domain, identity)
    }

    pub fn captured_range(source: &impl CollectionSource<Observation = Self>) -> Result<CapturedRange> {
        if !source.partition_is_consistent() {
            return Err(culprit_model::locate_error!(crate::invalid_page()));
        }
        let identity = Self::identity(source)?;
        Ok(CapturedRange {
            scope_id: identity.scoped_id(CAPTURE_SCOPE_DOMAIN, &())?,
            range: identity.observed.range.canonical()?,
        })
    }

    /// The caller has authenticated the source, checked its native acquisition and normalized the row.
    pub fn record_id(
        source: &impl CollectionSource<Observation = Self>,
        capture: &CaptureIdentity,
        key: RecordKey<'_>,
    ) -> Result<Option<OriginalDigest>> {
        Self::identity(source)?.record_id(capture, key)
    }

    fn identity<'a>(source: &'a impl CollectionSource<Observation = Self>) -> Result<SourceIdentity<'a>>
    where
        Self: 'a,
    {
        let (target, partition) = source.target_partition();
        let observation = source.observation();
        let activity = match observation {
            Self::Activity { snapshot, header: None, scope: None } => Some(snapshot),
            _ => None,
        };
        Ok(SourceIdentity {
            source: source.source_name(),
            target,
            partition,
            activity,
            observed: observation.observation_range()?,
        })
    }
}

fn invalid_source_partition() -> culprit_model::Error {
    culprit_model::locate_error!(crate::invalid_page(), "telemetry.export.source_partition_valid")
}

struct SourceIdentity<'a> {
    source: &'a str,
    target: &'a CollectionTarget,
    partition: &'a SourcePartition,
    activity: Option<&'a ActivitySnapshotDescription>,
    observed: ObservationRange,
}

impl SourceIdentity<'_> {
    fn scoped_id(&self, domain: &str, identity: &impl Serialize) -> Result<String> {
        if let Some(snapshot) = self.activity {
            let native = snapshot.population.receipt_identity(&snapshot.epoch, snapshot.scope, identity);
            self.partition.scoped_id(domain, self.target, self.source, &native)
        } else if let TelemetryRange::Focused { key } = &self.observed.range {
            self.partition.scoped_id(domain, self.target, self.source, &(key, identity))
        } else {
            self.partition.scoped_id(domain, self.target, self.source, identity)
        }
    }
}
