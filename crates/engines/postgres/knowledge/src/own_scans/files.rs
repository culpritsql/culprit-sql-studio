//! How long a server took to read, write and flush, from the rows of `pg_stat_io` that a capture saved.

use crate::maintenance::file_io;
use culprit_model::{
    ResetMarker,
    catalog::Setting,
    native_counters::{MeasurementValue, NativeCounterSet},
    resources::FileIo,
};
use culprit_protocol::saved_scan::{SavedCapture, SavedRow};
use std::collections::BTreeMap;

pub(super) const IO_SOURCE: &str = "pg_stat_io";
const IO_TIMING: &str = "track_io_timing";

pub(super) struct SavedFiles {
    /// How many rows the capture has of this source.
    pub rows: usize,
    /// Each kind of object, with the rows that it was added up from.
    pub files: Vec<(Vec<usize>, FileIo)>,
}

/// Adds the rows up for each kind of object, as the query of a scan does it.
pub(super) fn saved_files<Own, Source, Row: SavedRow>(capture: &SavedCapture<'_, Own, Source, Row>) -> SavedFiles {
    let mut objects: BTreeMap<&str, Object<'_>> = BTreeMap::new();
    let mut count = 0;
    for &(row, saved) in &capture.rows {
        if saved.sample().source.as_str() != IO_SOURCE {
            continue;
        }
        count += 1;
        let Some(counters) = saved.counters() else { continue };
        if let Some(object) = counters.properties.get("object") {
            objects.entry(object).or_default().0.push((row, counters));
        }
    }
    let timing = Setting::named(capture.settings, IO_TIMING).is_none_or(|setting| setting.value.trim() == "on");
    let files = objects.into_iter().filter_map(|(name, object)| {
        let file = file_io(name, timing, object.counted_since(), |column| object.column(column))?;
        Some((object.0.iter().map(|(row, _)| *row).collect(), file))
    });
    SavedFiles { rows: count, files: files.collect() }
}

/// The rows of one kind of object: one for each kind of process and each way that it reads and writes.
#[derive(Default)]
struct Object<'a>(Vec<(usize, &'a NativeCounterSet)>);

impl Object<'_> {
    /// A column of the scan's query. A row that lacks one of the counters adds nothing.
    fn column(&self, name: &str) -> Option<f64> {
        match name {
            "reads" => self.sum(|row| row("reads")),
            // Without timing, PostgreSQL counts zero milliseconds.
            "read_ms" => self.sum(|row| row("read_time")).filter(|ms| *ms > 0.0),
            "read_bytes" => {
                self.sum(|row| row("read_bytes")).or_else(|| self.sum(|row| Some(row("reads")? * row("op_bytes")?)))
            }
            "writes" => self.sum(|row| Some(row("writes")? + row("extends")?)),
            "write_ms" => self.sum(|row| Some(row("write_time")? + row("extend_time")?)).filter(|ms| *ms > 0.0),
            "write_bytes" => self
                .sum(|row| Some(row("write_bytes")? + row("extend_bytes")?))
                .or_else(|| self.sum(|row| Some((row("writes")? + row("extends")?) * row("op_bytes")?))),
            "fsyncs" => self.sum(|row| row("fsyncs")),
            "fsync_ms" => self.sum(|row| row("fsync_time")),
            _ => None,
        }
    }

    fn sum(&self, of_row: impl Fn(&dyn Fn(&str) -> Option<f64>) -> Option<f64>) -> Option<f64> {
        let values = self.0.iter().filter_map(|(_, counters)| of_row(&|name| number(counters, name)));
        values.reduce(|sum, value| sum + value)
    }

    /// The rows are reset together, except where a server resets one kind of process alone.
    fn counted_since(&self) -> Option<String> {
        let resets = self.0.iter().flat_map(|(_, row)| &row.counters).filter_map(|counter| match &counter.reset {
            ResetMarker::At(at) => Some(at),
            _ => None,
        });
        resets.min().cloned()
    }
}

fn number(row: &NativeCounterSet, name: &str) -> Option<f64> {
    Some(match row.counters.iter().find(|counter| counter.key == name)?.value {
        MeasurementValue::Integer(count) => count.get() as f64,
        MeasurementValue::Real(value) => value,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operational::{CounterReadContext, decode_values};

    fn row(version: u32, values: serde_json::Value) -> NativeCounterSet {
        let context =
            CounterReadContext { database_oid: "5", started_at: "2019-12-01T00:00:00Z", block_bytes: 8192, version };
        decode_values(IO_SOURCE, values, context).unwrap()
    }

    #[test]
    fn the_rows_of_an_object_are_added_up_as_the_query_does_it() {
        let of = |process: &str, reads: u64, read_time: f64, reset: &str| {
            row(
                160_000,
                serde_json::json!({
                    "backend_type": process, "object": "relation", "context": "normal", "op_bytes": 8192,
                    "reads": reads, "read_time": read_time, "writes": 3, "stats_reset": reset,
                }),
            )
        };
        let clients = of("client backend", 1_000, 30_000.0, "2020-01-01T00:00:00Z");
        let vacuum = of("autovacuum worker", 500, 1_500.0, "2019-12-31T00:00:00Z");
        let object = Object(vec![(0, &clients), (1, &vacuum)]);
        assert_eq!(object.column("reads"), Some(1_500.0));
        assert_eq!(object.column("read_ms"), Some(31_500.0));
        assert_eq!(object.column("read_bytes"), Some(1_500.0 * 8_192.0));
        // These rows don't say how often they made a file longer.
        assert_eq!(object.column("writes"), None);
        // The older of the two: the time of both is in the sum.
        let since = vacuum.counters.iter().find_map(|counter| counter.reset.at()).unwrap();
        assert_eq!(object.counted_since().as_deref(), Some(since));

        let untimed = of("client backend", 1_000, 0.0, "2020-01-01T00:00:00Z");
        assert_eq!(Object(vec![(0, &untimed)]).column("read_ms"), None);
    }
}
