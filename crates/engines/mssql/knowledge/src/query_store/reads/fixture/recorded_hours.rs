//! The Query Store of a server of its own, which closes one hour after the other. Like the closing hour it answers by
//! what a statement asks for. A plan has the ID of its query.

use super::{
    closing_hour::{definition, utc, with_text},
    compilation_row,
    history::{definition_row, extend, identified_runtime, options},
};
use crate::{
    query_store::reads::compilation::RECORDING_SQL,
    resources::reads::history::fixture::instance_pressure_row,
    row::{NativeRow, Val, replace},
    session::CLOCK,
    sql_parameter::SqlParameter,
};
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::parse_utc_instant;

/// Of Enterprise Edition.
const EDITION: i64 = 3;

/// What one query did in one hour.
#[derive(Clone, Copy)]
pub struct Runs {
    pub query: i64,
    /// They ended with an error.
    pub failed: bool,
    pub executions: i64,
    pub each_ms: i64,
}

pub struct RecordedHours {
    /// Query Store has recorded for weeks before these hours. Otherwise somebody has just cleared it or switched it on.
    pub has_older: bool,
    pub first_ends: DateTime<Utc>,
    pub hours: Vec<Vec<Runs>>,
    /// The text of each query that it has.
    pub queries: &'static [(i64, &'static str)],
}

impl RecordedHours {
    /// None is a statement that has nothing to do with Query Store.
    pub fn answer(&self, sql: &str, parameters: &[SqlParameter], now: DateTime<Utc>) -> Option<Vec<NativeRow>> {
        let asks = |what: &str| sql.contains(what);
        let rows = if sql == CLOCK {
            vec![NativeRow::of(&[("observed_at", Val::Text(utc(now))), ("metadata_visibility", Val::Int(1))])]
        } else if sql == RECORDING_SQL {
            vec![NativeRow::of(&[("actual_state_desc", Val::Text("READ_WRITE".into()))])]
        } else if asks("scheduler_population_rows") {
            vec![instance_pressure_row()]
        } else if asks("AS metadata_from") {
            vec![NativeRow::of(&[("observed_at", Val::Text(utc(now))), ("metadata_from", Val::Null)])]
        } else if asks("runtime_stats_interval_id AS id") {
            self.intervals(parameters, now)
        } else if asks("sys.database_query_store_options") {
            vec![options(EDITION, true)]
        } else if asks("FROM sys.query_store_replicas") {
            // SQL Server 2022 has this view, and no row in it without a replica.
            vec![]
        } else if asks("plan_id FROM sys.query_store_plan ORDER BY plan_id DESC") {
            vec![NativeRow::of(&[("plan_id", Val::Int(self.queries.iter().map(|(id, _)| *id).max().unwrap()))])]
        } else if asks("total_query_wait_time_ms") {
            vec![]
        } else if asks("count_executions") {
            self.runtime(parameters)
        } else if asks("count_compiles") {
            let [SqlParameter::Text(asked), ..] = parameters else { panic!("{parameters:?}") };
            let known = self.queries.iter().filter(|(id, _)| asked.contains(&format!("\"{id}\"")));
            known.map(|(id, _)| identified(&compilation_row(), *id)).collect()
        } else if asks("t.query_sql_text") && asks("(VALUES ") {
            let text = |(id, text): &(i64, &str)| {
                // Without the last two nobody knows whether it's a statement of the application.
                let own = [
                    ("query_text_id", Val::Int(*id)),
                    ("engine_internal", Val::Int(0)),
                    ("cloud_internal", Val::Int(0)),
                ];
                extend(&identified(&definition_row(text), *id), &own)
            };
            self.asked(parameters).map(|query| definition(text(query), sql, parameters)).collect()
        } else if asks("p.query_plan") && asks("(VALUES ") {
            let plan = |id: i64| identified(&with_text(id), id);
            self.asked(parameters).map(|(id, _)| definition(plan(*id), sql, parameters)).collect()
        } else {
            return None;
        };
        Some(rows)
    }

    /// How often somebody asked when a query was compiled.
    pub fn is_compilation(sql: &str) -> bool {
        sql.contains("count_compiles")
    }

    fn asked<'a>(&'a self, parameters: &'a [SqlParameter]) -> impl Iterator<Item = &'a (i64, &'static str)> {
        self.queries.iter().filter(|(id, _)| parameters.contains(&SqlParameter::Integer(*id)))
    }

    fn ends(&self, index: usize) -> DateTime<Utc> {
        self.first_ends + TimeDelta::hours(index as i64)
    }

    /// One interval by its ends, or those that ended between two moments.
    fn intervals(&self, parameters: &[SqlParameter], now: DateTime<Utc>) -> Vec<NativeRow> {
        let [SqlParameter::Integer(most), bounds @ ..] = parameters else { panic!("{parameters:?}") };
        let moments = bounds.iter().filter_map(|bound| match bound {
            SqlParameter::Text(at) => Some(parse_utc_instant(at).unwrap()),
            _ => None,
        });
        let fits = |ends: DateTime<Utc>| match moments.clone().collect::<Vec<_>>()[..] {
            [starts, until] => (ends - TimeDelta::hours(1), ends) == (starts, until),
            [from, until, at, ref after @ ..] => {
                ends > from && ends <= until && ends <= at && after.first().is_none_or(|after| ends > *after)
            }
            _ => panic!("{parameters:?}"),
        };
        let closed = (0..self.hours.len()).filter(|index| self.ends(*index) <= now && fits(self.ends(*index)));
        let row = |index: usize| {
            NativeRow::of(&[
                ("id", Val::Int(index as i64 + 1)),
                ("starts", Val::Text(utc(self.ends(index) - TimeDelta::hours(1)))),
                ("ends", Val::Text(utc(self.ends(index)))),
                ("has_older", Val::Int(i64::from(self.has_older || index > 0))),
                ("has_newer", Val::Int(1)),
            ])
        };
        closed.map(row).take(*most as usize).collect()
    }

    fn runtime(&self, parameters: &[SqlParameter]) -> Vec<NativeRow> {
        let [SqlParameter::Integer(most), SqlParameter::Integer(interval), rest @ ..] = parameters else {
            panic!("{parameters:?}")
        };
        let first = match rest.first() {
            Some(SqlParameter::Integer(plan)) => *plan,
            None => 0,
            other => panic!("{other:?}"),
        };
        let index = *interval as usize - 1;
        let last = Val::Text(utc(self.ends(index) - TimeDelta::minutes(1)));
        let row = |runs: &Runs| {
            let micros = runs.each_ms * 1_000;
            let row = replace(
                &identified_runtime(1, micros),
                &[
                    ("execution_type", Val::Int(if runs.failed { 4 } else { 0 })),
                    ("count_executions", Val::Int(runs.executions)),
                    ("first_execution_at", last.clone()),
                    ("last_execution_at", last.clone()),
                ],
            );
            identified(&row, runs.query)
        };
        let mut runs = self.hours[index].iter().filter(|runs| runs.query >= first).collect::<Vec<_>>();
        runs.sort_by_key(|runs| runs.query);
        runs.into_iter().take(*most as usize).map(row).collect()
    }
}

/// The columns that say which query or plan a row is about.
fn identified(row: &NativeRow, id: i64) -> NativeRow {
    let has = |name: &str| row.columns().any(|(column, _)| column == name);
    let own = [
        ("id", Val::Int(id)),
        ("query_id", Val::Int(id)),
        ("plan_id", Val::Int(id)),
        ("definition_plan_id", Val::Int(id)),
        ("query_hash", Val::Text(format!("{id:016X}"))),
        ("plan_hash", Val::Text(format!("{:016X}", id + 0x100))),
        ("query_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
    ];
    replace(row, &own.into_iter().filter(|(name, _)| has(name)).collect::<Vec<_>>())
}
