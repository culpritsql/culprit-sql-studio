//! Query Store counts the executions of an interval by plan, outcome and replica, and their waits also by category.
//! For some minutes after the interval has closed it returns several rows for one such count: a part is on disk and a
//! part still in memory. Later it combines them and drops row numbers. A count is therefore known by what it counts,
//! never by its row number, and rows of the same count are parts that add up.
mod parts;

use super::RuntimeMeasurement;
use crate::row::{
    NativeRow, RowError, count, decode_row, integer, invalid_data as malformed, optional_count,
    optional_nonnegative_number as optional_number, text,
};
use culprit_model::{
    NativeIdentity, Result,
    runtime_measurement::{
        MeasurementValue, NativeMeasurementKey, RuntimeMetricUnit, StatementReferences, WaitMeasurement,
    },
};
use culprit_protocol::TelemetryStream;

pub enum QueryStoreFragment {
    QueryRuntime(RuntimeMeasurement),
    QueryWaits(WaitMeasurement),
}

impl QueryStoreFragment {
    pub fn key_mut(&mut self) -> &mut NativeMeasurementKey {
        match self {
            Self::QueryRuntime(row) => &mut row.key,
            Self::QueryWaits(row) => &mut row.key,
        }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::QueryRuntime(row) => row.is_valid(),
            Self::QueryWaits(row) => row.is_valid(),
        }
    }

    pub fn is_same_count(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::QueryRuntime(row), Self::QueryRuntime(other)) => row.key.native == other.key.native,
            (Self::QueryWaits(row), Self::QueryWaits(other)) => {
                row.key.native == other.key.native && row.category == other.category
            }
            _ => false,
        }
    }

    /// Adds another part of the same count. False when no counter can hold the sum.
    #[must_use]
    pub fn add(&mut self, part: Self) -> bool {
        match (self, part) {
            (Self::QueryRuntime(row), Self::QueryRuntime(part)) => parts::add_runtime(row, part),
            (Self::QueryWaits(row), Self::QueryWaits(part)) => parts::add_waits(row, part),
            _ => false,
        }
    }
}

/// Without a number that can't be right, the rest of the row stays. The count then says itself what it lacks, because the
/// statistic is there without a value.
pub fn decode(row: &NativeRow, stream: TelemetryStream, references: StatementReferences) -> Result<QueryStoreFragment> {
    decode_row(row, |row| decode_all(row, stream, references.clone())).map(|(fragment, _)| fragment)
}

fn decode_all(
    row: &NativeRow,
    stream: TelemetryStream,
    references: StatementReferences,
) -> Result<QueryStoreFragment, RowError> {
    let outcome: u8 = integer(row, "execution_type")?.try_into().map_err(|_| malformed())?;
    let plan = integer(row, "plan_id")?.to_string();
    let mut native =
        NativeIdentity::new(plan.clone()).qualified("plan_id", plan).qualified("execution_type", outcome.to_string());
    if let Some(group) = crate::row::optional_integer(row, "replica_group_id")? {
        native = native.qualified("replica_group_id", group.to_string());
    }
    let key = NativeMeasurementKey { cohort: Some(cohort(&native)), native, references };
    Ok(match stream {
        TelemetryStream::QueryRuntime => QueryStoreFragment::QueryRuntime(RuntimeMeasurement {
            key,
            executions: count(row, "count_executions")?,
            metrics: super::runtime_fields::decode(row)?,
            page_server_reads: Some(Box::new(super::page_server_reads::decode(row)?)),
            is_forced: crate::row::optional_boolean(row, "is_forced")?,
            first_execution_at: Some(text(row, "first_execution_at")?),
            last_execution_at: Some(text(row, "last_execution_at")?),
        }),
        TelemetryStream::QueryWaits => QueryStoreFragment::QueryWaits(WaitMeasurement {
            key,
            category: u8::try_from(integer(row, "wait_category")?).map_err(|_| malformed())?.to_string(),
            unit: RuntimeMetricUnit::Milliseconds,
            total: optional_count(row, "total_query_wait_time_ms")?.map(MeasurementValue::Integer),
            average: optional_number(row, "avg_query_wait_time_ms")?,
            minimum: optional_count(row, "min_query_wait_time_ms")?.map(MeasurementValue::Integer),
            maximum: optional_count(row, "max_query_wait_time_ms")?.map(MeasurementValue::Integer),
            last: optional_count(row, "last_query_wait_time_ms")?.map(MeasurementValue::Integer),
            standard_deviation: optional_number(row, "stdev_query_wait_time_ms")?,
            category_description: wait_description(row, "wait_category_desc")?,
            outcome_description: wait_description(row, "execution_type_desc")?,
        }),
        _ => return Err(malformed().into()),
    })
}

fn wait_description(row: &NativeRow, name: &str) -> Result<Option<String>> {
    let value = crate::row::optional_text(row, name)?;
    if value.as_ref().is_some_and(|value| {
        value.encode_utf16().count() > culprit_model::runtime_measurement::MAX_NATIVE_WAIT_DESCRIPTION_UNITS
    }) {
        return Err(malformed());
    }
    Ok(value)
}

pub(super) const EXECUTION_POPULATION: &str = "query-store-execution-population";

/// Within the captured interval and exact native query incarnation, only the plan dimension is combinable.
/// Outcome, replica and any additional native dimensions remain independent execution populations.
fn cohort(native: &NativeIdentity) -> NativeIdentity {
    let mut cohort = native.clone();
    cohort.id = EXECUTION_POPULATION.into();
    cohort.qualifiers.remove("plan_id");
    cohort
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cohorts_preserve_every_native_dimension_except_the_explicit_plan() {
        let native = NativeIdentity::new("runtime-fragment-17")
            .qualified("plan_id", "42")
            .qualified("replica_group_id", "7")
            .qualified("execution_type", "0")
            .qualified("future-native-dimension", "preserved");
        let mut expected = native.qualifiers.clone();
        expected.remove("plan_id");
        assert_eq!(cohort(&native).qualifiers, expected);
        let mut another_plan = native.clone();
        another_plan.id = "another-fragment".into();
        another_plan.qualifiers.insert("plan_id".into(), "43".into());
        assert_eq!(cohort(&native), cohort(&another_plan));
        for dimension in ["replica_group_id", "execution_type", "future-native-dimension"] {
            let mut changed = native.clone();
            changed.qualifiers.insert(dimension.into(), "changed".into());
            assert_ne!(cohort(&native), cohort(&changed));
        }
        assert_eq!(native.qualifiers["plan_id"], "42");
    }
}
