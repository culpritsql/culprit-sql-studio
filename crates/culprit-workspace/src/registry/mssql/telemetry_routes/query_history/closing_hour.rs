//! A server whose Query Store closes an hour while somebody reads it. It answers by what a statement asks for, so the
//! reader may ask in any order, as often as it likes and over several connections.

use super::boxed::{plan_definition, query_definition};
use super::closed_interval::{runtime, wait};
use super::*;
use chrono::{DateTime, Utc};
use culprit_model::parse_utc_instant;
use culprit_mssql::sql_parameter::SqlParameter;

/// The hour of the recorded rows.
const RECORDED_END: &str = "2020-01-01T07:00:00Z";

pub(crate) struct ClosingHour {
    pub(crate) ends: DateTime<Utc>,
    /// Until then, one plan has several rows.
    pub(crate) combined: DateTime<Utc>,
}

impl ClosingHour {
    /// The same, however many rows they are in.
    pub(crate) const EXECUTIONS: u64 = 5;
    pub(crate) const WAITED_MS: i64 = 5_102;

    /// None is a statement that has nothing to do with Query Store.
    pub(crate) fn answer(&self, sql: &str, parameters: &[SqlParameter], now: DateTime<Utc>) -> Option<Vec<NativeRow>> {
        let asks = |what: &str| sql.contains(what);
        // The reader asks for the sizes first, and then names the most that it takes.
        let definition = |row: NativeRow| {
            let Some(SqlParameter::Integer(most)) = parameters.last().filter(|_| asks("AS payload")) else {
                return lengths(&row);
            };
            let fits = row
                .columns()
                .any(|(name, value)| name == "source_bytes" && matches!(value, Val::Int(bytes) if bytes <= most));
            if fits { row } else { replace(&row, &[("payload", Val::Null)]) }
        };
        let rows = if asks("AS metadata_from") {
            vec![NativeRow::of(&[("observed_at", Val::Text(utc(now))), ("metadata_from", Val::Null)])]
        } else if asks("runtime_stats_interval_id AS id") {
            let ends = [("id", Val::Int(1)), ("starts", at("2020-01-01T06:00:00Z")), ("ends", at(RECORDED_END))];
            if self.ends <= now { vec![NativeRow::of(&ends)] } else { vec![] }
        } else if asks("sys.database_query_store_options") {
            vec![options(5, true)]
        } else if asks("FROM sys.query_store_replicas") {
            vec![replica_row(1, 1, None)]
        } else if asks("plan_id FROM sys.query_store_plan ORDER BY plan_id DESC") {
            vec![NativeRow::of(&[("plan_id", Val::Int(4))])]
        } else if asks("avg_instance_cpu_percent") {
            vec![replace(&pressure(), &[("sample_at", Val::Text(utc(now))), ("observed_at", Val::Text(utc(now)))])]
        } else if asks("total_query_wait_time_ms") {
            self.waits(now)
        } else if asks("count_executions") {
            self.runtime(now)
        } else if asks("t.query_sql_text") && asks("(VALUES ") {
            let text = [("query_text_id", Val::Int(3))];
            let columns = query_definition();
            vec![definition(NativeRow::of(
                &columns.columns().map(|(name, value)| (name, value.clone())).chain(text).collect::<Vec<_>>(),
            ))]
        } else if asks("p.query_plan") && asks("(VALUES ") {
            vec![definition(plan_definition())]
        } else {
            return None;
        };
        Some(rows.iter().map(|row| self.dated(row)).collect())
    }

    pub(crate) fn is_counted_by(sql: &str) -> bool {
        sql.contains("count_executions") && !sql.contains("total_query_wait_time_ms")
    }

    fn runtime(&self, now: DateTime<Utc>) -> Vec<NativeRow> {
        if now < self.combined {
            return vec![
                runtime(2, (1.0, 1, 1, 1, 0.0), "2020-01-01T06:29:16.7100000Z"),
                runtime(2, (6.0, 9, 1, 9, 3.0), "2020-01-01T06:29:17.0400000Z"),
                runtime(1, (6.0, 6, 6, 6, 0.0), "2020-01-01T06:29:18.0630000Z"),
            ];
        }
        vec![runtime(5, (4.0, 6, 1, 9, 3.098_386_676_965_933_4), "2020-01-01T06:29:18.0630000Z")]
    }

    fn waits(&self, now: DateTime<Utc>) -> Vec<NativeRow> {
        if now < self.combined {
            return vec![
                wait(2_248, 749.333_333_333_333_4, 1_060.036_956_902_918_5),
                wait(2_854, 1_427.0, 1_427.594_939_049_589_1),
            ];
        }
        vec![wait(5_102, 1_020.4, 1_264.766_239_271_115_2)]
    }

    /// The recorded times, in the hour that closes here. The rows come from a boxed server, and Azure SQL has a group for
    /// the replica.
    fn dated(&self, row: &NativeRow) -> NativeRow {
        let moved = self.ends - parse_utc_instant(RECORDED_END).unwrap();
        let columns = row.columns().map(|(name, value)| {
            if name == "replica_group_id" {
                return (name, Val::Int(1));
            }
            let Val::Text(text) = value else { return (name, value.clone()) };
            let recorded = text.starts_with("2020-01-01T0").then(|| parse_utc_instant(text).unwrap());
            (name, recorded.map_or_else(|| value.clone(), |at| Val::Text(utc(at + moved))))
        });
        NativeRow::of(&columns.collect::<Vec<_>>())
    }
}

fn at(recorded: &str) -> Val {
    Val::Text(recorded.into())
}

fn utc(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}
