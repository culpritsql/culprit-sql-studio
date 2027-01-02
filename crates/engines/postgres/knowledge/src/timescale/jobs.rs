//! Column-aware Timescale job and continuous aggregate read declarations.

use std::collections::BTreeMap;

use culprit_model::{EngineOwners, Result, Source, UtcInstant, catalog_key, error::DeclaredRight};
use culprit_protocol::CollectionStop;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::family::iso_micros;

type Columns = BTreeMap<String, u32>;

mod continuous_aggregate_view;
mod report;
pub(crate) use report::present;
pub mod acquisition;
pub mod discovery;
pub mod evidence;
pub mod recorded;
mod schedule_view;
#[cfg(test)]
pub(crate) mod test_support;

use evidence::TimescaleRelationLabel;

// Every login may read these views until somebody takes that away.
pub const JOBS: Source = Source {
    name: "timescale-jobs",
    reads: catalog_key!("provider.postgres.source.jobs"),
    delivers: &[],
    needs: &[DeclaredRight::everywhere("SELECT ON timescaledb_information.jobs + job_stats")],
};
/// The views leave out the runs of every other job without a word.
pub(crate) const EVERY_RUN: &str = "MEMBER of the job owner or the database owner";
pub const JOB_RUNS: Source = Source {
    name: "timescale-job-runs",
    reads: catalog_key!("provider.postgres.source.job_runs"),
    delivers: &[],
    needs: &[DeclaredRight::everywhere("SELECT ON timescaledb_information.job_history + job_errors")
        .shows_every_row_with(EVERY_RUN)],
};
pub const CONTINUOUS_AGGREGATES: Source = Source {
    name: "timescale-continuous-aggregates",
    reads: catalog_key!("provider.postgres.source.continuous_aggregates"),
    delivers: &[],
    needs: &[DeclaredRight::everywhere("SELECT ON timescaledb_information.continuous_aggregates")],
};
const AGGREGATE_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(catalog_key!("view.jobs.continuous_aggregates.report_title"));
pub static JOBS_SECTION: culprit_check_kit::sections::JobsDecl = culprit_check_kit::sections::JobsDecl::new(
    culprit_postgres_portable::ID,
    &[JOBS.name, JOB_RUNS.name, CONTINUOUS_AGGREGATES.name],
    culprit_check_kit::sections::SectionTitle::new(catalog_key!("view.jobs.title")),
    &[
        "view.jobs.metric.schedule_interval",
        "view.jobs.metric.max_runtime",
        "view.jobs.metric.max_retries",
        "view.jobs.metric.retry_period",
        "view.jobs.metric.initial_start",
        "view.jobs.metric.next_start",
        "view.jobs.metric.last_status",
        "view.jobs.metric.total_runs",
        "view.jobs.metric.total_successes",
        "view.jobs.metric.total_failures",
        "view.jobs.metric.last_duration",
        "view.jobs.metric.last_start",
        "view.jobs.metric.last_success",
        "view.jobs.metric.stats_next_start",
        "view.jobs.metric.started_at",
        "view.jobs.metric.finished_at",
        "view.jobs.metric.sql_state",
        "view.jobs.metric.observed_at",
        "view.jobs.metric.scheduled",
        "view.jobs.metric.fixed_schedule",
        "view.jobs.metric.succeeded",
    ],
)
.with_observed_title(CONTINUOUS_AGGREGATES.name, AGGREGATE_TITLE);

pub const MATERIALIZATION_CATALOG: &str = include_str!("materialization_catalog.sql");

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RunView {
    History,
    Errors,
}

impl RunView {
    fn native_name(self) -> &'static str {
        match self {
            Self::History => "job_history",
            Self::Errors => "job_errors",
        }
    }
}
fn field(view: &Columns, alias: &str, column: &str) -> String {
    if view.contains_key(column) { format!("{alias}.{column}::text") } else { "NULL::text".into() }
}
// Whole seconds can place a row before the start of a native observation or run window.
fn timestamp(view: &Columns, alias: &str, column: &str) -> String {
    if !view.contains_key(column) {
        return "NULL::text".into();
    }
    moment(&format!("{alias}.{column}"))
}
fn moment(expression: &str) -> String {
    format!(
        "CASE WHEN {expression}='infinity'::timestamptz THEN 'infinity' WHEN {expression}='-infinity'::timestamptz THEN '-infinity' ELSE {} END",
        iso_micros(expression)
    )
}
const JOB_FIELDS: [&str; 14] = [
    "job_id",
    "proc_schema",
    "proc_name",
    "owner",
    "scheduled",
    "schedule_interval",
    "max_runtime",
    "max_retries",
    "retry_period",
    "fixed_schedule",
    "check_schema",
    "check_name",
    "hypertable_schema",
    "hypertable_name",
];
const JOB_CLOCKS: [&str; 2] = ["initial_start", "next_start"];
const STATISTICS_FIELDS: [&str; 6] =
    ["job_status", "last_run_status", "last_run_duration", "total_runs", "total_successes", "total_failures"];
const STATISTICS_CLOCKS: [&str; 3] = ["last_run_started_at", "last_successful_finish", "next_start"];
/// The native column of a run and the name that the read gives it.
const RUN_FIELDS: [(&str, &str); 5] = [
    ("job_id", "job_id"),
    ("pid", "process_id"),
    ("sqlerrcode", "sql_state"),
    ("proc_schema", "proc_schema"),
    ("proc_name", "proc_name"),
];

/// Every column that a release can lack. The read leaves a missing one out.
pub(crate) fn known_columns() -> Columns {
    let names = JOB_FIELDS.into_iter().chain(JOB_CLOCKS).chain(STATISTICS_FIELDS).chain(STATISTICS_CLOCKS);
    names.chain(RUN_FIELDS.map(|(native, _)| native)).map(|name| (name.to_owned(), 0)).collect()
}

/// How many rows a list has, also if the read takes only the first ones.
pub const ALL_ROWS: &str = "all_rows";
const COUNTED: &str = "(pg_catalog.count(*) OVER ())::text";
/// Of how many of all jobs the server shows this login the runs, also if the read takes only the first jobs.
pub const JOBS_WITH_RUNS: &str = "jobs_with_runs";
const SHOWS_RUNS: &str = "COALESCE(pg_catalog.pg_has_role(j.owner,'MEMBER'),false)";

pub fn states(jobs: &Columns, statistics: Option<&Columns>, limit: u32) -> String {
    let mut columns = vec![format!("{} AS observed_at", iso_micros("stamp.at"))];
    for column in JOB_FIELDS {
        columns.push(format!("{} AS {column}", field(jobs, "j", column)));
    }
    for column in JOB_CLOCKS {
        columns.push(format!("{} AS {column}", timestamp(jobs, "j", column)));
    }
    columns.push(if statistics.is_some() {
        "(s.job_id IS NOT NULL)::text AS stats_present".into()
    } else {
        "false::text AS stats_present".into()
    });
    for column in STATISTICS_FIELDS {
        let value = statistics.map_or_else(|| "NULL::text".into(), |view| field(view, "s", column));
        columns.push(format!("{value} AS stats_{column}"));
    }
    for column in STATISTICS_CLOCKS {
        let value = statistics.map_or_else(|| "NULL::text".into(), |view| timestamp(view, "s", column));
        columns.push(format!("{value} AS stats_{column}"));
    }
    let can_say = |names: [&str; 2]| statistics.is_some_and(|view| names.iter().all(|name| view.contains_key(*name)));
    let ended = if can_say(["last_run_started_at", "last_run_duration"]) {
        moment("(s.last_run_started_at + s.last_run_duration)")
    } else {
        "NULL::text".into()
    };
    columns.push(format!("{ended} AS stats_last_run_finished_at"));
    columns.push(format!("{SHOWS_RUNS}::text AS runs_shown"));
    columns.push(format!("(pg_catalog.count(*) FILTER (WHERE {SHOWS_RUNS}) OVER ())::text AS {JOBS_WITH_RUNS}"));
    let join =
        if statistics.is_some() { "LEFT JOIN timescaledb_information.job_stats s ON s.job_id=j.job_id" } else { "" };
    columns.push(format!("{COUNTED} AS {ALL_ROWS}"));
    // A cut may leave out any job but one that has just failed, runs, or is paused. The server runs only a few at once, so
    // the one that has run for the longest time comes before any number of paused ones.
    let mut order = vec![];
    if can_say(["last_run_status", "last_run_started_at"]) {
        order.push("CASE WHEN s.last_run_status='Failed' THEN s.last_run_started_at END DESC NULLS LAST");
    }
    if can_say(["job_status", "last_run_started_at"]) {
        order.push("CASE WHEN s.job_status='Running' THEN s.last_run_started_at END NULLS LAST");
    }
    if jobs.contains_key("scheduled") {
        order.push("j.scheduled");
    }
    order.push("j.job_id");
    format!(
        "WITH stamp AS (SELECT pg_catalog.clock_timestamp() AS at) SELECT {} FROM timescaledb_information.jobs j {join} CROSS JOIN stamp ORDER BY {} LIMIT {limit}",
        columns.join(","),
        order.join(",")
    )
}
/// TimescaleDB keeps the runs of a month, and 2.19 has no index on their time. So the read looks only through the newest
/// ones by their number.
/// https://github.com/timescale/timescaledb/blob/2.19.3/sql/pre_install/tables.sql (bgw_job_stat_history)
pub const NEWEST_RUNS: u32 = 100_000;
/// So many numbers below the last one the read looks for the newest run, and farther away only if there is none.
const BELOW_THE_LAST_NUMBER: [u32; 2] = [1_000, NEWEST_RUNS];

/// The sequence that numbers the runs. TimescaleDB lets everybody read it, so nobody needs the right to all sequences for it.
pub(crate) const NUMBERS_OF_RUNS: &str = "pg_catalog.pg_sequences s \
    WHERE s.schemaname='_timescaledb_internal' AND s.sequencename='bgw_job_stat_history_id_seq'";

/// `newest` has the number of the newest run that the login sees.
///
/// The view is a security barrier, so for an order by the number the server looks at every run that it keeps. With half
/// a million of them that alone can take longer than the read has for a statement. The sequence says at once which
/// number was given out last. It's only a hint, because that number can belong to no run, or to one that the login
/// doesn't see. So a run near it is the newest one, and only without any, or without a right to the sequence, the
/// server looks at all of them. For the number the server locks the sequence as it does for each new run, so neither waits
/// for the other.
fn newest_run(view: &str) -> String {
    let near = BELOW_THE_LAST_NUMBER.map(|numbers| {
        let bounds = numbers_up_to("n.id", "last_number", numbers);
        format!("(SELECT pg_catalog.max(n.id) FROM {view} n WHERE {bounds})")
    });
    format!(
        "last_number AS MATERIALIZED (SELECT s.last_value AS id FROM {NUMBERS_OF_RUNS}),\
         newest AS MATERIALIZED (SELECT COALESCE({},(SELECT pg_catalog.max(n.id) FROM {view} n)) AS id)",
        near.join(",")
    )
}
/// The server uses its index only for a bound that is a finished value. With TimescaleDB 2.32.3 a subtraction beside the
/// column stayed above the view. With both bounds the server expects few rows, so it doesn't take the index on the time.
fn numbers_up_to(column: &str, last: &str, numbers: u32) -> String {
    format!("{column}>(SELECT {last}.id-{numbers} FROM {last}) AND {column}<=(SELECT {last}.id FROM {last})")
}

pub fn runs(view: RunView, columns_in_view: &Columns, from: &UtcInstant, until: &UtcInstant, limit: u32) -> String {
    let mut columns = vec![format!("{} AS observed_at", iso_micros("stamp.at"))];
    columns.push(if view == RunView::History {
        "r.id::text AS native_run_id".into()
    } else {
        "NULL::text AS native_run_id".into()
    });
    columns.push(if view == RunView::History {
        "r.succeeded::text AS succeeded".into()
    } else {
        "NULL::text AS succeeded".into()
    });
    for (native, output) in RUN_FIELDS {
        columns.push(format!("{} AS {output}", field(columns_in_view, "r", native)));
    }
    columns.push(format!("{} AS started_at", iso_micros("r.start_time")));
    columns.push(format!("{} AS finished_at", iso_micros("r.finish_time")));
    // If all of the newest ones are from this window, older ones may be too, and nobody knows how many.
    columns.push(format!(
        "(SELECT CASE WHEN pg_catalog.sum(o.runs)<{NEWEST_RUNS} THEN pg_catalog.sum(o.runs) END FROM of_job o)::text AS {ALL_ROWS}"
    ));
    let columns = columns.join(",");
    let name = format!("timescaledb_information.{}", view.native_name());
    let window =
        format!("r.start_time>='{}'::timestamptz AND r.start_time<='{}'::timestamptz", from.as_str(), until.as_str());
    let of_job = |before: &str, failed: &str, window: &str| {
        format!(
            "WITH stamp AS (SELECT pg_catalog.clock_timestamp() AS at),{before}\
             of_job AS MATERIALIZED (SELECT r.job_id,pg_catalog.count(*) AS runs,\
             pg_catalog.max(r.start_time) FILTER (WHERE {failed}) AS last_failure \
             FROM {name} r WHERE {window} GROUP BY r.job_id)"
        )
    };
    // One job that fails all the time must not take the place of another one's failure.
    match view {
        // The view takes most of its columns out of a document. So the server opens those of the chosen runs only.
        RunView::History => {
            let failed = "(r.succeeded IS FALSE)";
            let window = format!("{} AND {window}", numbers_up_to("r.id", "newest", NEWEST_RUNS));
            let order = |run: &str| format!("is_the_last_failure DESC,failed DESC,{run}.start_time DESC,{run}.id DESC");
            format!(
                "{},chosen AS MATERIALIZED (SELECT r.id,r.start_time,{failed} AS failed,\
                 COALESCE({failed} AND r.start_time=f.last_failure,false) AS is_the_last_failure \
                 FROM {name} r LEFT JOIN of_job f ON f.job_id=r.job_id WHERE {window} ORDER BY {} LIMIT {limit}) \
                 SELECT {columns} FROM {name} r JOIN chosen c ON c.id=r.id CROSS JOIN stamp \
                 WHERE r.id=ANY(ARRAY(SELECT chosen.id FROM chosen)) ORDER BY {}",
                of_job(&format!("{},", newest_run(&name)), failed, &window),
                order("r"),
                order("c"),
            )
        }
        // It has only failures, and the server refuses an order by a constant.
        RunView::Errors => format!(
            "{} SELECT {columns} FROM {name} r LEFT JOIN of_job f ON f.job_id=r.job_id CROSS JOIN stamp WHERE {window} \
             ORDER BY (r.start_time=f.last_failure) DESC,r.start_time DESC,r.job_id LIMIT {limit}",
            of_job("", "true", &window)
        ),
    }
}

/// The views with an objective come first, because only they can be late. $1 has their names, each as a JSON array of its
/// schema and its name.
fn first_with_an_objective(views: &str) -> String {
    format!(
        "pg_catalog.jsonb_build_array({views}.view_schema,{views}.view_name)=ANY($1::text[]::jsonb[]) DESC,{views}.view_schema,{views}.view_name"
    )
}

pub fn continuous_aggregate_sql(granular_refresh: bool, limit: u32) -> String {
    let granular = if granular_refresh { "c.granular_refresh_enabled::text" } else { "NULL::text" };
    format!(
        "WITH stamp AS (SELECT pg_catalog.clock_timestamp() AS at) SELECT {} AS observed_at,\
         c.hypertable_schema::text,c.hypertable_name::text,c.view_schema::text,c.view_name::text,\
         c.view_owner::text,c.materialized_only::text,c.compression_enabled::text,\
         c.materialization_hypertable_schema::text,c.materialization_hypertable_name::text,\
         {granular} AS granular_refresh_enabled,{COUNTED} AS {ALL_ROWS} FROM timescaledb_information.continuous_aggregates c CROSS JOIN stamp \
         ORDER BY {} LIMIT {limit}",
        iso_micros("stamp.at"),
        first_with_an_objective("c"),
    )
}

/// Whoever reads one row too many leaves out the last one. So the rows keep the order in which they were chosen.
pub fn continuous_aggregate_materialization_sql(granular_refresh: bool, limit: u32) -> String {
    let config_sql = continuous_aggregate_sql(granular_refresh, limit);
    let join = include_str!("materialization.sql");
    format!(
        "SELECT cfg.*,frontier.mat_hypertable_id::text,frontier.watermark::text,frontier.lowest_modified_value::text,frontier.greatest_modified_value::text \
         FROM ({config_sql}) cfg {join} ORDER BY {}",
        first_with_an_objective("cfg")
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct MaterializationRow {
    pub native_id: Option<String>,
    pub watermark: i64,
    pub modified_range: Option<(i64, i64)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct ContinuousAggregateRow {
    pub observed_at: String,
    pub view: TimescaleRelationLabel,
    pub source_hypertable: TimescaleRelationLabel,
    pub materialization_hypertable: TimescaleRelationLabel,
    pub owner: String,
    pub materialized_only: bool,
    pub compression_enabled: bool,
    pub granular_refresh_enabled: Option<bool>,
    pub materialization: Option<MaterializationRow>,
}

impl ContinuousAggregateRow {
    pub fn decode<'a>(column: impl Fn(&str) -> Option<Option<&'a str>>) -> Result<Self> {
        let invalid = || CollectionStop::InvalidPage.error();
        let text =
            |name| column(name).flatten().filter(|value| !value.is_empty()).map(str::to_owned).ok_or_else(invalid);
        let flag = |name| match column(name) {
            Some(Some("t" | "true" | "on" | "1")) => Ok(true),
            Some(Some("f" | "false" | "off" | "0")) => Ok(false),
            _ => Err(invalid()),
        };
        let relation =
            |schema, name| -> Result<_> { Ok(TimescaleRelationLabel { schema: text(schema)?, name: text(name)? }) };
        let integer = |value: &str| value.parse::<i64>().map_err(|_| invalid());
        let materialization = match column("watermark").flatten() {
            None => None,
            Some(watermark) => {
                let watermark = integer(watermark)?;
                let modified_range =
                    match (column("lowest_modified_value").flatten(), column("greatest_modified_value").flatten()) {
                        (Some(from), Some(through)) => Some((integer(from)?, integer(through)?)),
                        (None, None) => None,
                        _ => return Err(invalid()),
                    };
                Some(MaterializationRow {
                    native_id: column("mat_hypertable_id").flatten().map(str::to_owned),
                    watermark,
                    modified_range,
                })
            }
        };
        Ok(Self {
            observed_at: text("observed_at")?,
            view: relation("view_schema", "view_name")?,
            source_hypertable: relation("hypertable_schema", "hypertable_name")?,
            materialization_hypertable: relation(
                "materialization_hypertable_schema",
                "materialization_hypertable_name",
            )?,
            owner: text("view_owner")?,
            materialized_only: flag("materialized_only")?,
            compression_enabled: flag("compression_enabled")?,
            granular_refresh_enabled: match column("granular_refresh_enabled") {
                Some(None) => None,
                Some(Some(_)) => Some(flag("granular_refresh_enabled")?),
                None => return Err(invalid()),
            },
            materialization,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Columns, RunView, UtcInstant, continuous_aggregate_sql, runs, states};

    #[test]
    fn scheduler_evidence_keeps_the_precision_of_its_observation_and_run_windows() {
        let from = UtcInstant::parse("2026-10-15T12:00:00.123456Z").unwrap();
        let until = UtcInstant::parse("2026-10-16T12:00:00.123456Z").unwrap();
        let columns = Columns::new();
        let history = runs(RunView::History, &columns, &from, &until, 1);
        let errors = runs(RunView::Errors, &columns, &from, &until, 1);
        const TIMESTAMPTZ_OID: u32 = 1184;
        let clock_columns =
            |names: &[&str]| -> Columns { names.iter().map(|name| (name.to_string(), TIMESTAMPTZ_OID)).collect() };
        let jobs = clock_columns(&["initial_start", "next_start"]);
        let stats = clock_columns(&["last_run_started_at", "last_successful_finish", "next_start"]);
        let schedules = states(&jobs, Some(&stats), 1);
        let aggregates = continuous_aggregate_sql(false, 1);
        let projection = |expression, name| format!("{} AS {name}", crate::family::iso_micros(expression));
        assert!(projection("stamp.at", "observed_at").contains("HH24:MI:SS.US"));
        for field in
            ["j.initial_start", "j.next_start", "s.last_run_started_at", "s.last_successful_finish", "s.next_start"]
        {
            assert!(schedules.contains(&crate::family::iso_micros(field)), "missing finite timestamp for {field}");
        }
        for sql in [&schedules, &history, &errors, &aggregates] {
            assert!(sql.contains(&projection("stamp.at", "observed_at")));
        }
        // An order would cost a look at every run, and a subtraction beside the column too.
        for bounds in [
            "n.id>(SELECT last_number.id-1000 FROM last_number) AND n.id<=(SELECT last_number.id FROM last_number)",
            "r.id>(SELECT newest.id-100000 FROM newest) AND r.id<=(SELECT newest.id FROM newest)",
        ] {
            assert!(history.contains(bounds), "{history}");
        }
        assert!(!history.contains("ORDER BY n.id") && !errors.contains("last_number"), "{history}");
        for sql in [&history, &errors] {
            assert!(sql.contains(&projection("r.start_time", "started_at")));
            assert!(sql.contains(&projection("r.finish_time", "finished_at")));
        }
    }
}
