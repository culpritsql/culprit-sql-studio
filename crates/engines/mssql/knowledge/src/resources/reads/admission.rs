//! One native resource-safety policy for bounded optional reads, independent of the scan/collector adapter.
use crate::resources::pool::history::{PoolPricing, PoolResourceSample};
use crate::session::{ReadError, SqlServerSession};
use culprit_protocol::CollectionStop;

const MAX_SAMPLE_AGE_SECONDS: i64 = 60;
const PRESSURE_CPU_PERCENT: f64 = 70.0;
const PRESSURE_WORKER_PERCENT: f64 = 50.0;
const PRESSURE_IO_PERCENT: f64 = 80.0;

pub async fn admit_resources<R: SqlServerSession>(reader: &mut R) -> std::result::Result<(), ReadError> {
    let latest = super::latest(reader).await.map_err(|error| match error {
        ReadError::Source(ref source)
            if matches!(
                source.detail,
                Some(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::InvalidPage))
            ) =>
        {
            ReadError::Stopped(CollectionStop::PressureUnavailable)
        }
        error => error,
    })?;
    pressure_admission(latest.as_ref()).map_err(ReadError::Stopped)
}
fn pressure_admission(latest: Option<&super::Latest>) -> std::result::Result<(), CollectionStop> {
    let latest = latest.ok_or(CollectionStop::PressureUnavailable)?;
    admit_values(latest.age_seconds(), |metric| latest.sample.value(metric))
}
fn admit_values(
    age: Option<i64>,
    value: impl Fn(crate::resources::database_history::Metric) -> Option<f64>,
) -> std::result::Result<(), CollectionStop> {
    use crate::resources::database_history::Metric;
    let age = age.ok_or(CollectionStop::PressureUnavailable)?;
    if age > MAX_SAMPLE_AGE_SECONDS {
        return Err(CollectionStop::PressureUnavailable);
    }
    for (metric, threshold) in [
        (Metric::Cpu, PRESSURE_CPU_PERCENT),
        (Metric::InstanceCpu, PRESSURE_CPU_PERCENT),
        (Metric::Workers, PRESSURE_WORKER_PERCENT),
        (Metric::DataIo, PRESSURE_IO_PERCENT),
        (Metric::LogWrite, PRESSURE_IO_PERCENT),
    ] {
        let value = value(metric).ok_or(CollectionStop::PressureUnavailable)?;
        if value >= threshold {
            return Err(CollectionStop::Pressure);
        }
    }
    Ok(())
}

/// The pool route checks the pool, never substitutes an idle anchor's database pressure.
pub async fn admit_pool_resources(reader: &mut impl SqlServerSession) -> std::result::Result<(), ReadError> {
    let rows = reader.query(&super::sql::POOL.latest(), vec![], 1).await?;
    let [row] = rows.as_slice() else {
        return Err(ReadError::Stopped(CollectionStop::PressureUnavailable));
    };
    let sample = PoolResourceSample::decode(row, PoolPricing::Unknown)
        .map_err(|_| ReadError::Stopped(CollectionStop::PressureUnavailable))?;
    let observed =
        crate::row::text(row, "observed_at").ok().and_then(|at| chrono::DateTime::parse_from_rfc3339(&at).ok());
    let sampled = chrono::DateTime::parse_from_rfc3339(sample.at()).ok();
    let age = observed
        .zip(sampled)
        .filter(|(observed, sampled)| observed >= sampled)
        .map(|(observed, sampled)| (observed - sampled).num_seconds());
    admit_values(age, |metric| sample.value_for_column(metric.native_column())).map_err(ReadError::Stopped)
}
