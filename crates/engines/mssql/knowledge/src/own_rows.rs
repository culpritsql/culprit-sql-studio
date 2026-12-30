//! Which rows a saved capture of SQL Server may hold.

use crate::{
    agent_jobs::AgentObservation,
    dataset::{DatasetRules, MssqlDataset, UnscopedRead},
    facts::MssqlFact,
    operations::change_capture::ChangeCaptureRead,
    own_scans::{ScanRow, ScanSource},
    plan_cache::summary::PlanCacheSummary,
    plan_capture::cache::CacheRead,
    request_work::compiler::focus::CompilerEvidence,
    resources::{
        counter_samples::CounterReadBinding,
        performance::{MssqlResourceGovernorCounterSet, PROFILE},
        processor_capture::ProcessorRead,
    },
};
use culprit_model::{
    ObservationBounds, Result, error_detail::CollectionStop, locate_error, native_counters::NativeCounterSet,
};
use culprit_mssql_portable::capture::{MssqlChangeCaptureFamily, MssqlQuestion};
use culprit_protocol::{
    CollectionStop as ProtocolStop, DatasetFields, ObservedSample, WarehousePrimary,
    activity::{ActivityFocusSource, ActivityLock, RequestPoint, RequestSession},
    own_rows::{
        Answered, CatalogEntry, FactOwner, MemberReads, OwnRows, OwnStateRow, RowFits, RowSource, RowView, RowsOf,
    },
};
use serde::Serialize;

type Fact<Session, Lock, Source, Row> = MssqlFact<RequestPoint<Session, Lock>, Source, Row>;

impl<Request, Source, Row> FactOwner for MssqlFact<Request, Source, Row> {
    type Dataset = MssqlDataset;
    type Question = MssqlQuestion;
    const MEMBER_READS: Option<MemberReads<MssqlDataset>> = Some(crate::dataset::MEMBER_READS);
}

impl<Request, Source, Row> culprit_protocol::OwnDiagnosticInputs for MssqlFact<Request, Source, Row> {
    fn query_history_namespace(
        name: &str,
        target: &culprit_protocol::CollectionTarget,
        partition: &culprit_protocol::SourcePartition,
        query_ids: &culprit_protocol::QueryIdGeneration,
    ) -> std::result::Result<(), culprit_protocol::DiagnosticInputIneligibility> {
        crate::query_store::identity::qualify_query_history_namespace(name, target, partition, query_ids)
    }

    fn database_failure_events(
        target: &culprit_protocol::CollectionTarget,
        partition: &culprit_protocol::SourcePartition,
        source: &str,
    ) -> std::result::Result<(), culprit_protocol::DiagnosticInputIneligibility> {
        crate::native_failures::extended_events::qualify_database_events(target, partition, source)
    }
}

impl<Session, Lock, Source, Row> OwnRows<Source, Row> for Fact<Session, Lock, Source, Row>
where
    Session: RequestSession,
    Lock: ActivityLock,
    RequestPoint<Session, Lock>: Serialize,
    Source: RowSource<Row> + ScanSource<Row> + ActivityFocusSource,
    Row: ScanRow<Self> + AgentObservation + CompilerEvidence<Request = RequestPoint<Session, Lock>>,
{
    /// Only SQL Server reads its dedicated suspect-page history state source.
    fn reserves(source: &str) -> bool {
        source == crate::suspect_pages::CAPTURE_SOURCE
    }

    fn check_read(source: &Source, scope: Option<&Self>) -> Result<()> {
        let is_source = source.source_name() == crate::suspect_pages::CAPTURE_SOURCE;
        let is_dataset = source
            .state_read()
            .is_some_and(|state| *state.dataset == DatasetFields::Native(MssqlDataset::SuspectPages.into()));
        let is_scope = matches!(scope, Some(MssqlFact::SuspectPagesScope { .. }));
        if is_source || is_dataset || is_scope {
            if is_source != is_dataset {
                return Err(locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error()));
            }
            let (Some(MssqlFact::SuspectPagesScope { native_database, database_writable }), Some(snapshot)) =
                (scope, source.operational_header())
            else {
                return Err(locate_error!(ProtocolStop::InvalidPage.error()));
            };
            let description =
                crate::suspect_pages::selected_description(source, snapshot, native_database, *database_writable)?;
            return (crate::suspect_pages::READ.selected.context)(&description).map(drop);
        }
        Ok(())
    }

    fn scope_holds(&self, source: &Source, row: RowView<'_, Self, Row>) -> Result<bool> {
        self.accepts_scoped_operational_row(source, row.row)
    }

    fn row_fits(source: &Source, rows: RowsOf<'_, Self>, row: RowView<'_, Self, Row>) -> Result<RowFits> {
        let dataset = match rows {
            RowsOf::Question(asked, answer) => return Ok(answers(source, asked, answer, row.own).into()),
            RowsOf::Dataset(dataset) => dataset,
        };
        CacheRead::require_row(source, row.own, row.row.sample_identity())?;
        let is_held = crate::reads::may_hold(source, row.own, row.row.sample_identity());
        let fits = match dataset {
            DatasetFields::Native(_) if !is_held => Some(false),
            DatasetFields::Native(native) => only_in(native, source, &row),
            _ if !is_held => return Ok(RowFits::No),
            _ => None,
        };
        if let Some(fits) = fits {
            return if fits {
                Ok(RowFits::Yes)
            } else {
                Err(locate_error!(
                    CollectionStop::InvalidPage.error(),
                    "telemetry.export.mssql_operational_row_matches_dataset"
                ))
            };
        }
        if let Some(sample) = row.row.counter_set() {
            return counters_fit(source, dataset, sample, &row.row.sample_identity()).map(RowFits::from);
        }
        Ok(row.judge_own(|own| own.fits_ordinary_snapshot(dataset, source)))
    }

    /// The host's own rules for a setting or a definition are enough.
    fn entry_fits(_: &Source, _: CatalogEntry<'_>) -> Result<RowFits> {
        Ok(RowFits::NoRule)
    }

    fn only_from(&self) -> Option<DatasetFields<MssqlDataset>> {
        self.catalog_dataset()
    }

    fn companion_primary(source: &Source, scope: Option<&Self>) -> Option<WarehousePrimary> {
        crate::warehouse_replay::companion_primary(source, scope)
    }
}

impl<Session: RequestSession, Lock: ActivityLock, Source, Row> OwnStateRow for Fact<Session, Lock, Source, Row> {
    fn state_row_key(&self) -> Option<String> {
        self.tuning_evidence().map(|value| value.key())
    }

    fn state_attribution_is_complete(&self) -> bool {
        self.tuning_evidence().is_some_and(|value| value.attribution_is_complete())
    }

    fn is_valid_state_row(&self, source: &str) -> bool {
        self.tuning_evidence().is_some_and(|value| value.is_valid_for(source))
    }
}

/// Only these three questions name the rows of their answer. The others return the rows of their dataset.
fn answers<Session, Lock, Source, Row>(
    source: &Source,
    asked: MssqlQuestion,
    answer: Answered<'_>,
    own: Option<&Fact<Session, Lock, Source, Row>>,
) -> bool
where
    Session: RequestSession,
    Lock: ActivityLock,
    Source: RowSource<Row>,
{
    let (target, _) = source.target_partition();
    match (asked, own) {
        (MssqlQuestion::OutputGrantRetention, Some(MssqlFact::ExecutionGrant(grant))) => {
            grant.fits_output_read(answer.execution, target)
        }
        (MssqlQuestion::WorkerStarvation, Some(MssqlFact::MssqlWorkerStarvation(point))) => {
            answer.single.is_some() && *answer.execution == point.context && point.is_valid()
        }
        (MssqlQuestion::CurrentExecutionProfile, Some(MssqlFact::MssqlCurrentExecutionProfile(point))) => {
            answer.single.is_some()
                && *target == answer.execution.target
                && *answer.execution == point.context
                && point.is_valid()
        }
        _ => false,
    }
}

/// The rule of a dataset that holds one family of rows and nothing else. `None` if any ordinary row may stand there.
fn only_in<Session, Lock, Source, Row>(
    dataset: MssqlDataset,
    source: &Source,
    row: &RowView<'_, Fact<Session, Lock, Source, Row>, Row>,
) -> Option<bool>
where
    Session: RequestSession,
    Lock: ActivityLock,
    Source: RowSource<Row> + ScanSource<Row>,
    Row: ScanRow<Fact<Session, Lock, Source, Row>>,
{
    let (target, _) = source.target_partition();
    Some(match dataset.unscoped_read(target, true) {
        UnscopedRead::Refused => false,
        UnscopedRead::Processor(read) => {
            read.matches_source(source)
                && row
                    .row
                    .cpu_profile_row()
                    .is_ok_and(|sample| read.accepts_row(&sample, || source.operational_context()))
        }
        UnscopedRead::ChangeCapture(family) => change_fits(family, source, row.own),
        UnscopedRead::RequestMeasurement => row.own.is_some_and(|own| {
            source.read_context().is_ok_and(|context| own.matches_request_measurement(dataset, &context))
        }),
        UnscopedRead::NativeMeasurement => {
            row.own.is_some_and(|own| own.matches_native_measurement(dataset, target, &row.row.sample_identity()))
        }
        UnscopedRead::PlanCacheSummary => target.database().is_some() && PlanCacheSummary::accepts_row(row.row),
        UnscopedRead::Standard => return None,
    })
}

fn change_fits<Session, Lock, Source, Row>(
    family: MssqlChangeCaptureFamily,
    source: &Source,
    own: Option<&Fact<Session, Lock, Source, Row>>,
) -> bool
where
    Session: RequestSession,
    Lock: ActivityLock,
    Source: RowSource<Row> + ScanSource<Row>,
{
    let Some(point) = own.and_then(MssqlFact::change_capture_point) else { return false };
    let (Some(header), Ok(context)) = (source.operational_header(), source.operational_context()) else { return false };
    point.family() == family
        && ChangeCaptureRead::from_snapshot(family, header, context, source.continuity(), false)
            .is_ok_and(|read| read.accepts_point(point))
}

fn counters_fit<Row>(
    source: &(impl RowSource<Row> + ScanSource<Row>),
    dataset: DatasetFields<MssqlDataset>,
    sample: &NativeCounterSet,
    observed: &ObservedSample<'_>,
) -> Result<bool> {
    let Some(binding) = CounterReadBinding::from_observation(sample, observed) else { return Ok(false) };
    let operational = dataset == DatasetFields::Operational;
    Ok(match binding {
        CounterReadBinding::CpuPool(_) | CounterReadBinding::CpuHistory(_) => false,
        CounterReadBinding::NumaNode => ProcessorRead::NumaNodes.matches_source(source),
        // The counters of one database belong to a read that recorded which database it asked for.
        CounterReadBinding::DatabasePerformance => false,
        // So do those of a pool: a read without the pool's proof has no authority to name one.
        CounterReadBinding::ResourceGovernor => {
            operational
                && source.operational_header().is_some()
                && !MssqlResourceGovernorCounterSet::claims_pool(sample)
                && source
                    .operational_context()
                    .is_ok_and(|context| MssqlResourceGovernorCounterSet::fits_context(sample, &context))
        }
        CounterReadBinding::InstancePerformance => operational && instance_counters_fit(sample, source),
        CounterReadBinding::ProcessCpu(point) => point.fits(&source.operational_context()?),
        CounterReadBinding::Portable => true,
    })
}

fn instance_counters_fit<Row>(sample: &NativeCounterSet, source: &impl RowSource<Row>) -> bool {
    let Ok(observed_at) = PROFILE.observed_at(sample) else { return false };
    let Some(snapshot) = source.operational_header() else { return true };
    let Some(bounds) = ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until) else {
        return false;
    };
    observed_at.is_none_or(|at| bounds.contains(at))
        && sample.ratios.iter().all(|ratio| ratio.observed_at.as_deref().is_none_or(|at| bounds.contains(at)))
}
