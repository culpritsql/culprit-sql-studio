//! Which rows a saved capture of SQL Server may hold.

use crate::{
    agent_jobs::AgentObservation,
    dataset::{DatasetRules, MssqlDataset, UnscopedRead},
    facts::MssqlFact,
    operations::change_capture::ChangeCaptureRead,
    own_scans::{ScanRow, ScanSource},
    plan_cache::summary::PlanCacheSummary,
    request_work::compiler::focus::CompilerEvidence,
    resources::{
        counter_samples::CounterReadBinding,
        performance::{MssqlResourceGovernorCounterSet, PROFILE},
        processor_capture::ProcessorRead,
        space::read::StorageRow,
    },
};
use culprit_model::{
    ObservationBounds, Result, error_detail::CollectionStop, locate_error, native_counters::NativeCounterSet,
};
use culprit_mssql_portable::capture::{MssqlChangeCaptureFamily, MssqlQuestion};
use culprit_protocol::{
    DatasetFields, ObservedSample,
    activity::{ActivityFocusSource, ActivityLock, RequestPoint, RequestSession},
    own_rows::{Answered, CatalogEntry, FactOwner, MemberReads, OwnRows, RowFits, RowSource, RowView, RowsOf},
};
use serde::Serialize;

type Fact<Session, Lock, Source, Row> = MssqlFact<RequestPoint<Session, Lock>, Source, Row>;

impl<Request, Source, Row> FactOwner for MssqlFact<Request, Source, Row> {
    type Dataset = MssqlDataset;
    type Question = MssqlQuestion;
    const MEMBER_READS: Option<MemberReads<MssqlDataset>> = Some(crate::dataset::MEMBER_READS);
}

impl<Session, Lock, Source, Row> OwnRows<Source, Row> for Fact<Session, Lock, Source, Row>
where
    Session: RequestSession,
    Lock: ActivityLock,
    RequestPoint<Session, Lock>: Serialize,
    Source: RowSource<Row> + ScanSource<Row> + ActivityFocusSource,
    Row: ScanRow<Self> + AgentObservation + CompilerEvidence<Request = RequestPoint<Session, Lock>>,
{
    /// Its sources have the names of the server's own views, which another engine may use too.
    fn reserves(_: &str) -> bool {
        false
    }

    /// The host's own rules for a read are enough.
    fn check_read(_: &Source, _: Option<&Self>) -> Result<()> {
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
        if let DatasetFields::Native(native) = dataset
            && let Some(fits) = only_in(native, source, &row)
        {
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
        if let Some(StorageRow::OperationalSpace(space)) = row.row.storage_row().map(|stored| stored.row) {
            return Ok(space.fits_source(source).into());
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
