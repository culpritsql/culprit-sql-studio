//! One native resource-safety policy for bounded optional reads, independent of the scan/collector adapter.
use crate::resources::database_history::Metric;
use crate::resources::load_check::{self, Limit, Reading};
use crate::resources::pool::history::{PoolPricing, PoolResourceSample};
use crate::session::{ReadError, ReadResult, SqlServerSession};
use culprit_model::{
    LimitedResource::{Cpu, DataReads, LogWrites, Workers},
    MeasuredLoad,
    MeasurementScope::{self, Database, Pool},
    error::PressureReading,
};
use culprit_protocol::{CollectionStop, recipes::ReadUse};

const MAX_SAMPLE_AGE_SECONDS: u32 = 60;
const PRESSURE_CPU_PERCENT: f64 = 70.0;
const PRESSURE_WORKER_PERCENT: f64 = 50.0;
const PRESSURE_IO_PERCENT: f64 = 80.0;

pub async fn admit_resources<R: SqlServerSession>(reader: &mut R) -> ReadResult<()> {
    let latest = super::latest(reader).await.map_err(|error| match error.stop() {
        Some(CollectionStop::InvalidPage) => without_sample(Database, None),
        _ => error,
    })?;
    let latest = latest.ok_or_else(|| without_sample(Database, None))?;
    let values = |metric: Metric| (metric.scope(), latest.sample.value(metric));
    let passed = admit_values(reader.declared_use(), Database, latest.age_seconds(), values)?;
    reader.measured_loads(culprit_protocol::read_metrics::ReadLoads::passed(passed));
    Ok(())
}

pub(super) fn without_sample(scope: MeasurementScope, age: Option<u32>) -> ReadError {
    PressureReading::without_sample(scope, age).refusal().into()
}

/// The loads that have room.
fn admit_values(
    uses: ReadUse,
    sampled: MeasurementScope,
    age: Option<i64>,
    value: impl Fn(Metric) -> (MeasurementScope, Option<f64>),
) -> ReadResult<Vec<MeasuredLoad>> {
    let age = age.and_then(|age| u32::try_from(age).ok());
    let Some(age) = age.filter(|age| *age <= MAX_SAMPLE_AGE_SECONDS) else {
        return Err(without_sample(sampled, age));
    };
    let readings = [
        (Metric::Cpu, Cpu, PRESSURE_CPU_PERCENT),
        (Metric::InstanceCpu, Cpu, PRESSURE_CPU_PERCENT),
        (Metric::Workers, Workers, PRESSURE_WORKER_PERCENT),
        (Metric::DataIo, DataReads, PRESSURE_IO_PERCENT),
        (Metric::LogWrite, LogWrites, PRESSURE_IO_PERCENT),
    ]
    .map(|(metric, resource, limit)| {
        let (scope, value) = value(metric);
        Reading {
            load: MeasuredLoad { scope, resource },
            metric: metric.native_column(),
            value,
            limit: Limit::At(limit),
        }
    });
    load_check::admit(uses, &readings, age).map_err(|reading| reading.refusal().into())
}

/// The pool route checks the pool, never substitutes an idle anchor's database pressure.
pub async fn admit_pool_resources(reader: &mut impl SqlServerSession) -> ReadResult<()> {
    let rows = reader.query(&super::sql::POOL.latest(), vec![], 1).await?;
    let [row] = rows.as_slice() else {
        return Err(without_sample(Pool, None));
    };
    let sample = PoolResourceSample::decode(row, PoolPricing::Unknown).map_err(|_| without_sample(Pool, None))?;
    let observed = crate::row::text(row, "observed_at").ok().and_then(|at| culprit_model::parse_utc_instant(&at).ok());
    let sampled = culprit_model::parse_utc_instant(sample.at()).ok();
    let age = observed
        .zip(sampled)
        .filter(|(observed, sampled)| observed >= sampled)
        .map(|(observed, sampled)| (observed - sampled).num_seconds());
    let passed = admit_values(reader.declared_use(), Pool, age, |metric| {
        sample.metric_for_column(metric.native_column()).map_or((Pool, None), |metric| (metric.scope, metric.value))
    })?;
    reader.measured_loads(culprit_protocol::read_metrics::ReadLoads::passed(passed));
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
mod read_tests;
