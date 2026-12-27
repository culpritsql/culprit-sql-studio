//! An Azure SQL database in memory. It answers the statements of the real Query Store reader from a generated
//! workload, so that the reader itself ranks the queries, checks the versions and hides the values.
use chrono::{DateTime, Utc};
use culprit_model::plan::digest;
use culprit_mssql::{
    query_store::{
        intervals,
        reads::{
            catalog_sql,
            fixture::{definition_row, runtime_row, summary_row},
            history::fixture::{authority, native_platform, options, pressure},
        },
    },
    row::{NativeRow, Val, replace},
    session::{ReadError, ReadResult, SqlServerSession},
    sql_parameter::SqlParameter,
};
use culprit_protocol::{CollectionStop, SourceShutdown};
use std::{collections::BTreeMap, sync::Arc};

/// One plan of a query, with its executions in the interval and what one of them costs on average.
pub struct Plan {
    pub id: i64,
    pub query: i64,
    pub executions: i64,
    /// CPU, duration and logical reads.
    pub costs: [i64; 3],
    /// Query Store hasn't combined its counts yet.
    in_parts: bool,
}

/// Why the server has no body for a query or a plan.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Absent {
    Restricted,
    Encrypted,
    Oversized,
    Missing,
    /// The header is there, and the body is gone when it is asked for.
    Evicted,
    TooSlow,
}

pub struct Database {
    pub name: String,
    pub plans: Vec<Plan>,
    pub absent_queries: BTreeMap<i64, Absent>,
    pub absent_plans: BTreeMap<i64, Absent>,
}

impl Database {
    /// Seventy queries with one to three plans. Every database has its own costs.
    pub fn generated(seed: i64) -> Self {
        let cost = |plan: i64, factor: i64, modulus: i64| 1 + (plan * factor + seed * 7_919) % modulus;
        let queries = (1..=70).flat_map(|query| (0..=query % 3).map(move |_| query));
        let plans = queries
            .zip(1..)
            .map(|(query, id)| Plan {
                id,
                query,
                executions: 2 + cost(id, 31, 47),
                costs: [cost(id, 104_729, 100_003), cost(id, 15_485_863, 250_007), cost(id, 32_452_843, 5_003)],
                in_parts: id % 4 == 0,
            })
            .collect();
        let name = format!("db{seed}");
        Self { name, plans, absent_queries: BTreeMap::new(), absent_plans: BTreeMap::new() }
    }

    pub fn sql(&self, query: i64, value: &str) -> String {
        format!("SELECT name FROM dbo.t{query} WHERE code = {value}")
    }

    pub fn xml(&self, plan: i64, value: &str) -> String {
        format!(
            r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementId="{plan}" StatementText="SELECT {value}"/></Statements></Batch></BatchSequence></ShowPlanXML>"#
        )
    }

    fn secret(&self) -> String {
        format!("'secret of {}'", self.name)
    }

    /// The runtime rows of an interval, ordered as the reader asks for them. A count in two parts has two rows.
    fn runtime(&self) -> impl Iterator<Item = NativeRow> {
        self.plans.iter().flat_map(|plan| {
            let first = if plan.in_parts { 1 } else { plan.executions };
            [first, plan.executions - first].into_iter().filter(|executions| *executions > 0).map(|executions| {
                let [cpu, duration, reads] = plan.costs;
                with(
                    &with(&runtime_row(duration), &self.identity(plan)),
                    &[
                        ("replica_group_id", Val::Int(1)),
                        ("execution_type", Val::Int(0)),
                        ("count_executions", Val::Int(executions)),
                        ("avg_cpu_time", Val::Float(cpu as f64)),
                        ("avg_logical_io_reads", Val::Float(reads as f64)),
                    ],
                )
            })
        })
    }

    /// Every execution waited for one millisecond.
    fn waits(&self) -> impl Iterator<Item = NativeRow> {
        self.runtime().map(|row| {
            let executions = culprit_mssql::row::integer(&row, "count_executions").unwrap();
            with(
                &row,
                &[
                    ("wait_category", Val::Int(3)),
                    ("total_query_wait_time_ms", Val::Int(executions)),
                    ("avg_query_wait_time_ms", Val::Float(1.0)),
                    ("min_query_wait_time_ms", Val::Int(1)),
                    ("max_query_wait_time_ms", Val::Int(1)),
                    ("last_query_wait_time_ms", Val::Int(1)),
                    ("stdev_query_wait_time_ms", Val::Float(0.0)),
                    ("wait_category_desc", Val::Null),
                    ("execution_type_desc", Val::Null),
                ],
            )
        })
    }

    fn identity(&self, plan: &Plan) -> Vec<(&'static str, Val)> {
        let known = ["context_settings_id", "object_id", "query_initial_compile_at", "plan_initial_compile_at"];
        let row = summary_row();
        let known = known.map(|name| {
            let value = row.columns().find(|(column, _)| *column == name).unwrap().1;
            (name, value.clone())
        });
        let own = [
            ("plan_id", Val::Int(plan.id)),
            ("definition_plan_id", Val::Int(plan.id)),
            ("plan_hash", Val::Text(format!("{:016X}", plan.id))),
            ("query_id", Val::Int(plan.query)),
            ("query_hash", Val::Text(format!("{:016X}", plan.query))),
        ];
        known.into_iter().chain(own).collect()
    }

    /// The header of a query or a plan, and its body when it fits into `limit` bytes.
    fn definition(&self, is_plan: bool, id: i64, limit: i64) -> NativeRow {
        let plan = self.plans.iter().find(|plan| if is_plan { plan.id == id } else { plan.query == id }).unwrap();
        let (absent, text) = if is_plan {
            (self.absent_plans.get(&id), self.xml(id, &self.secret()))
        } else {
            (self.absent_queries.get(&id), self.sql(id, &self.secret()))
        };
        let bytes = match absent {
            Some(Absent::Missing) => Val::Null,
            Some(Absent::Oversized) => Val::Int(64 * 1024 * 1024),
            _ => Val::Int(text.encode_utf16().count() as i64 * 2),
        };
        let has_body = limit > 0 && !matches!(absent, Some(Absent::Missing | Absent::Oversized | Absent::Evicted));
        let mut row = with(
            &with(&definition_row(&text), &self.identity(plan)),
            &[
                ("id", Val::Int(id)),
                ("query_text_id", Val::Int(plan.query)),
                ("restricted", Val::Bool(absent == Some(&Absent::Restricted))),
                ("encrypted", Val::Bool(absent == Some(&Absent::Encrypted))),
                ("source_bytes", bytes),
                ("payload", if has_body { Val::Text(text.clone()) } else { Val::Null }),
            ],
        );
        if is_plan {
            row = with(
                &row,
                &[
                    ("engine_version", Val::Text("12.0".into())),
                    ("compatibility_level", Val::Int(170)),
                    ("count_compiles", Val::Int(1)),
                    ("plan_last_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
                    ("plan_content_digest", Val::Text(digest(text.as_bytes()).to_string())),
                ],
            );
        }
        row
    }
}

/// `row` with these columns, whether it had them or not.
fn with(row: &NativeRow, values: &[(&str, Val)]) -> NativeRow {
    let others = row.columns().filter(|(name, _)| !values.iter().any(|(key, _)| key == name));
    NativeRow::new(
        others.chain(values.iter().map(|(name, value)| (*name, value))).map(|(name, value)| (name, value.clone())),
    )
}

/// One connection. `breaks` ends the read at its first wait statement.
pub struct Session {
    pub database: Arc<Database>,
    pub now: DateTime<Utc>,
    pub breaks: bool,
    pub queries: u32,
}

impl Session {
    fn page(rows: impl Iterator<Item = NativeRow>, parameters: &[SqlParameter]) -> Vec<NativeRow> {
        let number = |index: usize| match parameters.get(index) {
            Some(SqlParameter::Integer(value)) => Some(*value),
            _ => None,
        };
        let first = number(2).unwrap_or(0);
        let plan = |row: &NativeRow| culprit_mssql::row::integer(row, "plan_id").unwrap();
        rows.filter(|row| plan(row) >= first).take(number(0).unwrap() as usize).collect()
    }

    fn definitions(&self, sql: &str, parameters: &[SqlParameter]) -> ReadResult<Vec<NativeRow>> {
        let is_plan = sql.contains("plan_content_digest");
        let numbers = parameters.iter().map(|parameter| match parameter {
            SqlParameter::Integer(value) => *value,
            _ => unreachable!("a definition is asked for by its number"),
        });
        let mut ids = numbers.collect::<Vec<_>>();
        let limit = ids.pop().unwrap();
        if is_plan {
            ids.pop();
        }
        ids.retain(|id| *id >= 0);
        let absent = if is_plan { &self.database.absent_plans } else { &self.database.absent_queries };
        if limit > 0 && ids.iter().any(|id| absent.get(id) == Some(&Absent::TooSlow)) {
            return Err(ReadError::Stopped(CollectionStop::TimedOut));
        }
        Ok(ids.into_iter().map(|id| self.database.definition(is_plan, id, limit)).collect())
    }
}

#[async_trait::async_trait]
impl SqlServerSession for Session {
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        culprit_protocol::recipes::ReadUse::EVERYTHING
    }
    fn engine(&self) -> culprit_model::Engine {
        let roster = culprit_model::Roster::new([&culprit_mssql_portable::PROFILE], &[]).unwrap();
        roster.require(&culprit_mssql::ID).unwrap()
    }

    async fn query(
        &mut self,
        sql: &str,
        parameters: Vec<SqlParameter>,
        row_limit: usize,
    ) -> ReadResult<Vec<NativeRow>> {
        self.queries += 1;
        let name = || Val::Text(self.database.name.clone());
        let rows = if sql.contains(" AS payload") {
            self.definitions(sql, &parameters)?
        } else if sql.contains("total_query_wait_time_ms") {
            if self.breaks {
                return Err(ReadError::Stopped(CollectionStop::TimedOut));
            }
            Self::page(self.database.waits(), &parameters)
        } else if sql.contains("count_executions") {
            Self::page(self.database.runtime(), &parameters)
        } else if sql == catalog_sql::MAX_PLAN {
            vec![NativeRow::of(&[("plan_id", Val::Int(self.database.plans.len() as i64))])]
        } else if sql == catalog_sql::REPLICAS {
            let replica = [("replica_group_id", Val::Int(1)), ("role_type", Val::Int(1)), ("replica_name", Val::Null)];
            vec![NativeRow::of(&replica)]
        } else if sql == catalog_sql::options() {
            vec![options(5, true)]
        } else if sql == culprit_mssql::instance::AUTHORITY_CHECKS[0] {
            vec![native_platform(5)]
        } else if sql.contains("selected_database_id") {
            let own = [
                ("database_name", name()),
                ("catalog_database_name", name()),
                ("incarnation", Val::Text(format!("logical {}", self.database.name))),
                ("observed_at", Val::Text(self.now.to_rfc3339())),
            ];
            vec![replace(&authority(5), &own)]
        } else if sql.contains("sys.query_store_runtime_stats_interval") {
            let [_, SqlParameter::Text(from), SqlParameter::Text(until)] = parameters.as_slice() else {
                unreachable!("an interval is asked for by its bounds")
            };
            let row = [
                ("id", Val::Int(interval_id(from))),
                ("starts", Val::Text(from.clone())),
                ("ends", Val::Text(until.clone())),
                ("has_older", Val::Int(1)),
                ("has_newer", Val::Int(1)),
            ];
            intervals::decode(&NativeRow::of(&row)).unwrap();
            vec![NativeRow::of(&row)]
        } else if sql == culprit_mssql::resources::reads::sql::DATABASE.latest() {
            vec![pressure()]
        } else {
            panic!("nobody has written an answer to this statement: {sql}")
        };
        assert!(rows.len() <= row_limit);
        Ok(rows)
    }

    fn queries(&self) -> u32 {
        self.queries
    }

    fn connection_generation(&self) -> Option<u64> {
        Some(1)
    }

    async fn close(&mut self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
}

/// Query Store numbers its intervals. Here the number is the hour at which one starts.
pub fn interval_id(from: &str) -> i64 {
    from[11..13].parse().unwrap()
}
