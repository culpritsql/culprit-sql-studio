//! One native resource-safety policy for bounded optional reads, independent of the scan/collector adapter.
use crate::read_use::{LogUse, ReadUse};
use crate::resources::database_history::Metric;
use crate::resources::pool::history::{PoolPricing, PoolResourceSample};
use crate::session::{ReadError, ReadResult, SqlServerSession};
use culprit_model::{
    MeasurementScope::{self, Database, Pool},
    error::PressureReading,
};
use culprit_protocol::CollectionStop;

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
    reader.passed_loads(&passed);
    Ok(())
}

pub(super) fn without_sample(scope: MeasurementScope, age: Option<u32>) -> ReadError {
    PressureReading::without_sample(scope, age).refusal().into()
}

/// Whether a read may go on although this load is known and at its limit, because it says that it adds nothing to it.
fn adds_nothing(uses: ReadUse, metric: Metric) -> bool {
    matches!((metric, uses.log), (Metric::LogWrite, LogUse::WritesNone))
}

/// The loads that have room.
fn admit_values(
    uses: ReadUse,
    sampled: MeasurementScope,
    age: Option<i64>,
    value: impl Fn(Metric) -> (MeasurementScope, Option<f64>),
) -> ReadResult<Vec<MeasurementScope>> {
    let age = age.and_then(|age| u32::try_from(age).ok());
    if age.is_none_or(|age| age > MAX_SAMPLE_AGE_SECONDS) {
        return Err(without_sample(sampled, age));
    }
    let (mut passed, mut full) = (vec![], None);
    for (metric, limit) in [
        (Metric::Cpu, PRESSURE_CPU_PERCENT),
        (Metric::InstanceCpu, PRESSURE_CPU_PERCENT),
        (Metric::Workers, PRESSURE_WORKER_PERCENT),
        (Metric::DataIo, PRESSURE_IO_PERCENT),
        (Metric::LogWrite, PRESSURE_IO_PERCENT),
    ] {
        let (scope, value) = value(metric);
        if value.is_some_and(|value| value >= limit) && adds_nothing(uses, metric) {
            full = Some(scope);
            continue;
        }
        if value.is_none_or(|value| value >= limit) {
            let metric = Some(metric.native_column().to_owned());
            let reading = PressureReading { scope, metric, value, limit: Some(limit), sample_age_seconds: age };
            return Err(reading.refusal().into());
        }
        passed.push(scope);
    }
    // This read may go on, but the others still wait for that load.
    passed.retain(|scope| Some(*scope) != full);
    Ok(passed)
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
    reader.passed_loads(&passed);
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod read_tests;
