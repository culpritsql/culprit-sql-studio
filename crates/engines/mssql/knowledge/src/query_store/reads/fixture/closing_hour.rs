//! A server whose Query Store closes an hour while somebody reads it. It answers by what a statement asks for, so the
//! reader may ask in any order, as often as it likes and over several connections.

use super::history::{
    extend, lengths, options, plan_definition, pressure, query_definition, replica_row, runtime, wait,
};
use crate::{
    row::{NativeRow, Val, replace},
    sql_parameter::SqlParameter,
};
use chrono::{DateTime, Utc};
use culprit_model::parse_utc_instant;

/// The hour of the recorded rows.
const RECORDED_END: &str = "2020-01-01T07:00:00Z";

pub struct ClosingHour {
    pub ends: DateTime<Utc>,
    /// Until then, one plan has several rows.
    pub combined: DateTime<Utc>,
    /// The IDs of its plans, in order. Each of them has the same counters.
    pub plans: &'static [i64],
}

impl ClosingHour {
    pub const ONE_PLAN: &'static [i64] = &[4];
    /// Those of each plan. They are the same, however many rows they are in.
    pub const EXECUTIONS: u64 = 5;
    pub const WAITED_MS: i64 = 5_102;

    /// When the hour begins and ends, in the words of the server.
    pub fn bounds(&self) -> [String; 2] {
        [self.ends - chrono::TimeDelta::hours(1), self.ends].map(utc)
    }

    /// None is a statement that has nothing to do with Query Store.
    pub fn answer(&self, sql: &str, parameters: &[SqlParameter], now: DateTime<Utc>) -> Option<Vec<NativeRow>> {
        let asks = |what: &str| sql.contains(what);
        let definition = |row: NativeRow| definition(row, sql, parameters);
        let rows = if let Some(rows) = about_the_database(sql, self.plans.last().copied(), now) {
            rows
        } else if asks("runtime_stats_interval_id AS id") {
            let ends = [
                ("id", Val::Int(1)),
                ("starts", at("2020-01-01T06:00:00Z")),
                ("ends", at(RECORDED_END)),
                ("has_older", Val::Int(1)),
                ("has_newer", Val::Int(1)),
            ];
            if self.ends <= now { vec![NativeRow::of(&ends)] } else { vec![] }
        } else if asks("total_query_wait_time_ms") {
            self.page(self.waits(now), parameters)
        } else if asks("count_executions") {
            self.page(self.runtime(now), parameters)
        } else if asks("t.query_sql_text") && asks("(VALUES ") {
            let text = [("query_text_id", Val::Int(3))];
            let columns = query_definition();
            vec![definition(NativeRow::of(
                &columns.columns().map(|(name, value)| (name, value.clone())).chain(text).collect::<Vec<_>>(),
            ))]
        } else if asks("p.query_plan") && asks("(VALUES ") {
            let asked = self.plans.iter().filter(|plan| parameters.contains(&SqlParameter::Integer(**plan)));
            asked.map(|plan| definition(with_text(*plan))).collect()
        } else {
            return None;
        };
        Some(rows.iter().map(|row| self.dated(row)).collect())
    }

    fn page(&self, rows: Vec<NativeRow>, parameters: &[SqlParameter]) -> Vec<NativeRow> {
        let rows = self.plans.iter().flat_map(|plan| rows.iter().map(|row| of_plan(row, *plan)));
        rows_from(rows.collect(), parameters)
    }

    pub fn is_counted_by(sql: &str) -> bool {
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

/// What Query Store says about itself, whatever its hours have. One that was just cleared has no plan, so it has no row
/// for the newest one.
pub(super) fn about_the_database(sql: &str, newest_plan: Option<i64>, now: DateTime<Utc>) -> Option<Vec<NativeRow>> {
    let asks = |what: &str| sql.contains(what);
    let row = if asks("AS metadata_from") {
        NativeRow::of(&[("observed_at", Val::Text(utc(now))), ("metadata_from", Val::Null)])
    } else if asks("sys.database_query_store_options") {
        options(5, true)
    } else if asks("FROM sys.query_store_replicas") {
        replica_row(1, 1, None)
    } else if asks("plan_id FROM sys.query_store_plan ORDER BY plan_id DESC") {
        return Some(newest_plan.map(|plan| NativeRow::of(&[("plan_id", Val::Int(plan))])).into_iter().collect());
    } else if asks("avg_instance_cpu_percent") && asks("TOP (1) ") {
        // The check of the load asks for the newest sample alone. A read of all samples isn't about Query Store.
        replace(&pressure(), &[("sample_at", Val::Text(utc(now))), ("observed_at", Val::Text(utc(now)))])
    } else {
        return None;
    };
    Some(vec![row])
}

/// The most rows that the reader takes, from the plan on where its page before this one ended.
pub(super) fn rows_from(rows: Vec<NativeRow>, parameters: &[SqlParameter]) -> Vec<NativeRow> {
    let [SqlParameter::Integer(most), _, rest @ ..] = parameters else { panic!("{parameters:?}") };
    let first = rest.first().map_or(0, |plan| match plan {
        SqlParameter::Integer(plan) => *plan,
        other => panic!("{other:?}"),
    });
    let plan = |row: &NativeRow| match row.get("plan_id") {
        Some(Val::Int(plan)) => *plan,
        other => panic!("{other:?}"),
    };
    rows.into_iter().filter(|row| plan(row) >= first).take(*most as usize).collect()
}

/// The reader asks for the sizes first, and then names the most that it takes.
pub(super) fn definition(row: NativeRow, sql: &str, parameters: &[SqlParameter]) -> NativeRow {
    let Some(SqlParameter::Integer(most)) = parameters.last().filter(|_| sql.contains("AS payload")) else {
        return lengths(&row);
    };
    let fits =
        row.columns().any(|(name, value)| name == "source_bytes" && matches!(value, Val::Int(bytes) if bytes <= most));
    if fits { row } else { replace(&row, &[("payload", Val::Null)]) }
}

pub(super) fn of_plan(row: &NativeRow, plan: i64) -> NativeRow {
    replace(row, &["id", "plan_id", "definition_plan_id"].map(|column| (column, Val::Int(plan))))
}

/// A plan whose text the server has.
pub(super) fn with_text(plan: i64) -> NativeRow {
    let xml = format!(
        r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan" Version="1.{plan}"><BatchSequence/></ShowPlanXML>"#
    );
    let digest = Val::Text(culprit_model::plan::digest(xml.as_bytes()));
    let bytes = Val::Int((xml.encode_utf16().count() * 2) as i64);
    let row = of_plan(&plan_definition(), plan);
    extend(&replace(&row, &[("source_bytes", bytes), ("payload", Val::Text(xml))]), &[("plan_content_digest", digest)])
}

fn at(recorded: &str) -> Val {
    Val::Text(recorded.into())
}

pub(super) fn utc(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}
