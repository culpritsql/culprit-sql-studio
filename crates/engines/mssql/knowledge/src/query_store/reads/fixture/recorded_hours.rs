//! The Query Store of a server that closes one hour after the other. A test says what every query did in each of them. As
//! in `closing_hour`, the server answers by what a statement asks for.

use super::{
    closing_hour::{about_the_database, definition, rows_from, utc, with_text},
    compilation_row,
    history::{definition_row, extend, identified_runtime, identified_wait, options},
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

/// Two queries with the same hash and text are the same statement.
#[derive(Clone, Copy)]
pub struct Query {
    pub id: i64,
    pub plan: i64,
    pub hash: &'static str,
    pub sql: &'static str,
}

/// What one query did in one hour. Without any run there is no row.
#[derive(Clone, Copy)]
pub struct Work {
    pub query: i64,
    /// They ended with an error.
    pub failed: bool,
    pub runs: i64,
    pub elapsed_ms: i64,
    pub lock_ms: i64,
    /// What it wrote of the log. SQL Server says so since 2017, and a test that isn't about it leaves it out.
    pub log_bytes: Option<i64>,
}

pub struct RecordedHours {
    /// It isn't a database of Azure SQL.
    pub on_own_server: bool,
    /// Query Store has recorded for weeks before these hours. Otherwise somebody has just cleared it or switched it on.
    pub has_older: bool,
    pub queries: Vec<Query>,
    /// When the first hour ends. One follows the other.
    pub first_ends: DateTime<Utc>,
    pub hours: Vec<Vec<Work>>,
    /// Query Store can show a plan later than the counters of its query.
    pub shows_plans: bool,
}

impl RecordedHours {
    pub fn ends(&self, hour: usize) -> DateTime<Utc> {
        self.first_ends + TimeDelta::hours(hour as i64)
    }

    /// None is a statement that has nothing to do with Query Store.
    pub fn answer(&self, sql: &str, parameters: &[SqlParameter], now: DateTime<Utc>) -> Option<Vec<NativeRow>> {
        let asks = |what: &str| sql.contains(what);
        let newest_plan = self.queries.iter().map(|query| query.plan).max();
        let own = self.on_own_server.then(|| about_the_server(sql, now)).flatten();
        if let Some(rows) = own.or_else(|| about_the_database(sql, newest_plan, now)) {
            return Some(rows);
        }
        let asked = |id: i64| parameters.contains(&SqlParameter::Integer(id));
        Some(if asks("runtime_stats_interval_id AS id") {
            self.intervals(parameters, now)
        } else if asks("total_query_wait_time_ms") {
            let waited = |work: &Work, hour| (work.lock_ms > 0).then(|| self.waited(work, hour));
            rows_from(self.rows(parameters, waited), parameters)
        } else if asks("count_executions") {
            rows_from(self.rows(parameters, |work, hour| Some(self.ran(work, hour))), parameters)
        } else if Self::is_compilation(sql) {
            let [SqlParameter::Text(asked), ..] = parameters else { panic!("{parameters:?}") };
            let known = self.queries.iter().filter(|query| asked.contains(&format!("\"{}\"", query.id)));
            known.map(|query| self.named(&compilation_row(), query, query.id)).collect()
        } else if asks("t.query_sql_text") && asks("(VALUES ") {
            let queries = self.queries.iter().filter(|query| asked(query.id));
            queries.map(|query| definition(self.text_of(query), sql, parameters)).collect()
        } else if asks("p.query_plan") && asks("(VALUES ") {
            let queries = self.queries.iter().filter(|query| asked(query.plan));
            queries.map(|query| definition(self.plan_of(query), sql, parameters)).collect()
        } else {
            return None;
        })
    }

    /// Somebody asks when a query was compiled.
    pub fn is_compilation(sql: &str) -> bool {
        sql.contains("count_compiles")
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
        let closed = (0..self.hours.len()).filter(|hour| self.ends(*hour) <= now && fits(self.ends(*hour)));
        let row = |hour: usize| {
            NativeRow::of(&[
                ("id", Val::Int(hour as i64 + 1)),
                ("starts", Val::Text(utc(self.ends(hour) - TimeDelta::hours(1)))),
                ("ends", Val::Text(utc(self.ends(hour)))),
                ("has_older", Val::Int(i64::from(self.has_older || hour > 0))),
                ("has_newer", Val::Int(1)),
            ])
        };
        closed.map(row).take(*most as usize).collect()
    }

    /// Of the hour that the second parameter names, in the order of the plans.
    fn rows(&self, parameters: &[SqlParameter], row: impl Fn(&Work, usize) -> Option<NativeRow>) -> Vec<NativeRow> {
        let SqlParameter::Integer(id) = parameters[1] else { panic!("{parameters:?}") };
        let hour = id as usize - 1;
        let mut work: Vec<_> = self.hours[hour].iter().filter(|work| work.runs > 0).collect();
        work.sort_by_key(|work| self.query(work).plan);
        work.into_iter().filter_map(|work| row(work, hour)).collect()
    }

    fn query(&self, work: &Work) -> &Query {
        self.queries.iter().find(|query| query.id == work.query).expect("a query that the test has named")
    }

    /// Each run took the same time, which Query Store has in microseconds.
    fn ran(&self, work: &Work, hour: usize) -> NativeRow {
        let average = work.elapsed_ms as f64 * 1_000.0 / work.runs as f64;
        let counted = [
            ("count_executions", Val::Int(work.runs)),
            ("avg_duration", Val::Float(average)),
            ("stdev_duration", Val::Float(0.0)),
            ("min_duration", Val::Int(average.floor() as i64)),
            ("max_duration", Val::Int(average.ceil() as i64)),
            ("avg_cpu_time", Val::Float(average / 10.0)),
        ];
        let row = replace(&identified_runtime(1, 1_000), &counted);
        let logged = work.log_bytes.map(|bytes| {
            let each = Val::Int(bytes / work.runs);
            let average = ("avg_log_bytes_used", Val::Float(bytes as f64 / work.runs as f64));
            let [last, min, max] = ["last_log_bytes_used", "min_log_bytes_used", "max_log_bytes_used"];
            [average, (last, each.clone()), (min, each.clone()), (max, each), ("stdev_log_bytes_used", Val::Float(0.0))]
        });
        self.measured(&logged.map_or(row.clone(), |logged| replace(&row, &logged)), work, hour)
    }

    fn waited(&self, work: &Work, hour: usize) -> NativeRow {
        let average = work.lock_ms as f64 / work.runs as f64;
        let counted = [
            ("avg_query_wait_time_ms", Val::Float(average)),
            ("last_query_wait_time_ms", Val::Int(0)),
            ("min_query_wait_time_ms", Val::Int(0)),
            ("max_query_wait_time_ms", Val::Int(work.lock_ms)),
            ("stdev_query_wait_time_ms", Val::Float(average)),
        ];
        self.measured(&replace(&identified_wait(1, work.lock_ms), &counted), work, hour)
    }

    /// The columns that the counters and the waits of one hour share.
    fn measured(&self, row: &NativeRow, work: &Work, hour: usize) -> NativeRow {
        let (query, ends) = (self.query(work), self.ends(hour));
        let shared = [
            ("execution_type", Val::Int(if work.failed { 4 } else { 0 })),
            ("first_execution_at", Val::Text(utc(ends - TimeDelta::minutes(59)))),
            ("last_execution_at", Val::Text(utc(ends - TimeDelta::minutes(1)))),
        ];
        self.named(&replace(row, &shared), query, query.plan)
    }

    fn text_of(&self, query: &Query) -> NativeRow {
        // Without the last two nobody knows whether it's a statement of the application.
        let own =
            [("query_text_id", Val::Int(query.id)), ("engine_internal", Val::Int(0)), ("cloud_internal", Val::Int(0))];
        self.named(&extend(&definition_row(query.sql), &own), query, query.id)
    }

    /// A plan that isn't there yet has its row and its identity, only no text.
    fn plan_of(&self, query: &Query) -> NativeRow {
        let row = self.named(&with_text(query.plan), query, query.plan);
        let texts = ["source_bytes", "payload", "plan_content_digest"].map(|column| (column, Val::Null));
        if self.shows_plans { row } else { replace(&row, &texts) }
    }

    /// The columns that say which query or plan a row is about.
    fn named(&self, row: &NativeRow, query: &Query, id: i64) -> NativeRow {
        // Long before the first hour, so that no hour has a new query.
        let compiled = Val::Text(utc(self.first_ends - TimeDelta::days(1)));
        let names = [
            ("id", Val::Int(id)),
            ("plan_id", Val::Int(query.plan)),
            ("definition_plan_id", Val::Int(query.plan)),
            ("query_id", Val::Int(query.id)),
            ("query_hash", Val::Text(query.hash.into())),
            ("plan_hash", Val::Text(format!("{:016X}", 0x5000 + query.plan))),
            ("query_initial_compile_at", compiled.clone()),
            ("plan_initial_compile_at", compiled),
        ];
        let has = |name: &str| row.columns().any(|(column, _)| column == name);
        replace(row, &names.into_iter().filter(|(name, _)| has(name)).collect::<Vec<_>>())
    }
}

/// What a server of its own says otherwise than Azure SQL.
fn about_the_server(sql: &str, now: DateTime<Utc>) -> Option<Vec<NativeRow>> {
    let asks = |what: &str| sql.contains(what);
    Some(if sql == CLOCK {
        vec![NativeRow::of(&[("observed_at", Val::Text(utc(now))), ("metadata_visibility", Val::Int(1))])]
    } else if sql == RECORDING_SQL {
        vec![NativeRow::of(&[("actual_state_desc", Val::Text("READ_WRITE".into()))])]
    } else if asks("scheduler_population_rows") {
        vec![instance_pressure_row()]
    } else if asks("sys.database_query_store_options") {
        vec![options(EDITION, true)]
    } else if asks("FROM sys.query_store_replicas") {
        // SQL Server 2022 has this view, and no row in it without a replica.
        vec![]
    } else {
        return None;
    })
}
