//! Adds one part of a count to another. Counts and totals add up, and averages weigh each part by its executions.
//! SQL Server keeps the deviation of the whole population, so the two deviations give the exact one of both parts.
//! A statistic that the parts can't give together is unavailable, never estimated.
use crate::query_store::RuntimeMeasurement;
use culprit_model::{
    Counter,
    runtime_measurement::{MeasurementValue, RuntimeMetric, WaitMeasurement},
};
use culprit_mssql_portable::reports::page_reads::PageServerReadStatistics;
use std::cmp::Ordering;

pub(super) fn add_runtime(row: &mut RuntimeMeasurement, part: RuntimeMeasurement) -> bool {
    let Some(executions) = sum(row.executions, part.executions) else { return false };
    if part.executions.get() == 0 {
        return true;
    }
    if row.executions.get() == 0 {
        *row = part;
        return true;
    }
    let join = Join {
        share: Some(part.executions.get() as f64 / executions.get() as f64),
        latest: compare_instants(&part.last_execution_at, &row.last_execution_at),
    };
    row.executions = executions;
    for (metric, part) in row.metrics.iter_mut().zip(&part.metrics) {
        join.metric(metric, part);
    }
    if let Some((pages, part)) = row.page_server_reads.as_mut().zip(part.page_server_reads.as_ref()) {
        join.pages(pages, part);
    }
    row.is_forced = row.is_forced.filter(|_| row.is_forced == part.is_forced);
    if compare_instants(&part.first_execution_at, &row.first_execution_at) == Some(Ordering::Less) {
        row.first_execution_at = part.first_execution_at;
    }
    if join.latest == Some(Ordering::Greater) {
        row.last_execution_at = part.last_execution_at;
    }
    true
}

pub(super) fn add_waits(row: &mut WaitMeasurement, part: WaitMeasurement) -> bool {
    let total = match row.total.as_ref().zip(part.total.as_ref()) {
        Some((row, part)) => match integers(row, part).and_then(|(row, part)| sum(row, part)) {
            Some(total) => Some(MeasurementValue::Integer(total)),
            None => return false,
        },
        None => None,
    };
    let share = executions(row).zip(executions(&part)).map(|(row, part)| part / (row + part));
    // No column says which part is the later one.
    let join = Join { share, latest: None };
    row.total = total;
    (row.average, row.standard_deviation) =
        join.moments((row.average, row.standard_deviation), (part.average, part.standard_deviation));
    row.minimum = extreme(&row.minimum, &part.minimum, Counter::min);
    row.maximum = extreme(&row.maximum, &part.maximum, Counter::max);
    row.last = join.last(row.last.take(), part.last);
    for (label, part) in [
        (&mut row.category_description, part.category_description),
        (&mut row.outcome_description, part.outcome_description),
    ] {
        *label = label.take().filter(|label| Some(label) == part.as_ref());
    }
    true
}

/// The wait view doesn't count executions. Its average is the total of all executions that waited, divided by their
/// number, so the two give the number back.
fn executions(row: &WaitMeasurement) -> Option<f64> {
    let quotient = row.total.as_ref()?.integer()? as f64 / row.average?;
    let count = quotient.round();
    (quotient.is_finite() && count >= 1.0 && (quotient - count).abs() <= count * 1e-9).then_some(count)
}

struct Join {
    /// The part's share of all executions, when their numbers are known.
    share: Option<f64>,
    /// How the part's last execution compares with the row's.
    latest: Option<Ordering>,
}

impl Join {
    fn metric(&self, row: &mut RuntimeMetric, part: &RuntimeMetric) {
        (row.average, row.standard_deviation) =
            self.moments((row.average, row.standard_deviation), (part.average, part.standard_deviation));
        row.minimum = extreme(&row.minimum, &part.minimum, Counter::min);
        row.maximum = extreme(&row.maximum, &part.maximum, Counter::max);
        row.last = self.last(row.last.take(), part.last.clone());
    }

    fn pages(&self, row: &mut PageServerReadStatistics, part: &PageServerReadStatistics) {
        let extreme = |row: &Option<String>, part: &Option<String>, pick: fn(i64, i64) -> i64| {
            let count = |value: &Option<String>| PageServerReadStatistics::native_count(value.as_deref()?);
            Some(pick(count(row)?, count(part)?).to_string())
        };
        (row.average_pages, row.standard_deviation_pages) = self.moments(
            (row.average_pages, row.standard_deviation_pages),
            (part.average_pages, part.standard_deviation_pages),
        );
        row.minimum_pages = extreme(&row.minimum_pages, &part.minimum_pages, i64::min);
        row.maximum_pages = extreme(&row.maximum_pages, &part.maximum_pages, i64::max);
        row.last_pages = self.last(row.last_pages.take(), part.last_pages.clone());
    }

    /// The average and the deviation of both parts.
    fn moments(
        &self,
        (row_average, row_deviation): (Option<f64>, Option<f64>),
        (part_average, part_deviation): (Option<f64>, Option<f64>),
    ) -> (Option<f64>, Option<f64>) {
        let Some(((share, row), part)) = self.share.zip(row_average).zip(part_average) else { return (None, None) };
        let average = (row + (part - row) * share).clamp(row.min(part), row.max(part));
        let deviation = row_deviation.zip(part_deviation).map(|(of_row, of_part)| {
            let within = (1.0 - share) * of_row * of_row + share * of_part * of_part;
            (within + share * (1.0 - share) * (part - row) * (part - row)).sqrt()
        });
        (Some(average), deviation.filter(|deviation| deviation.is_finite()))
    }

    /// The value of the latest execution. Parts whose order is unknown must agree on it.
    fn last<T: PartialEq>(&self, row: Option<T>, part: Option<T>) -> Option<T> {
        match self.latest {
            Some(Ordering::Greater) => part,
            Some(Ordering::Less) => row,
            Some(Ordering::Equal) | None => row.filter(|row| Some(row) == part.as_ref()),
        }
    }
}

fn sum(row: Counter, part: Counter) -> Option<Counter> {
    row.get().checked_add(part.get()).map(Counter::new)
}

fn integers(row: &MeasurementValue, part: &MeasurementValue) -> Option<(Counter, Counter)> {
    match (row, part) {
        (MeasurementValue::Integer(row), MeasurementValue::Integer(part)) => Some((*row, *part)),
        _ => None,
    }
}

fn extreme(
    row: &Option<MeasurementValue>,
    part: &Option<MeasurementValue>,
    pick: fn(Counter, Counter) -> Counter,
) -> Option<MeasurementValue> {
    let (row, part) = integers(row.as_ref()?, part.as_ref()?)?;
    Some(MeasurementValue::Integer(pick(row, part)))
}

fn compare_instants(part: &Option<String>, row: &Option<String>) -> Option<Ordering> {
    let instant = |value: &Option<String>| culprit_model::parse_utc_instant(value.as_deref()?).ok();
    Some(instant(part)?.cmp(&instant(row)?))
}

#[cfg(test)]
mod tests;
