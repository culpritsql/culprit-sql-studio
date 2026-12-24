//! Keep native scalar fixture interventions and exact metadata selection on their owned SQL Server connections.
use super::*;
use culprit_model::Counter;
use culprit_model::{NativePlanIdentity, Result};
use culprit_mssql_knowledge::catalog::statistics::MssqlStatisticsSnapshot;
mod blocking;
pub use blocking::HeldBlocker;
mod forcing_metadata;

#[derive(Clone, Copy)]
pub enum ScalarEdit {
    Recompile,
    DropProcedure,
    RefreshStatistics,
    EnableQueryStore,
    FlushQueryStore,
}

impl Probe {
    pub async fn edit(&mut self, edit: ScalarEdit) {
        let sql = match edit {
            ScalarEdit::Recompile => "EXEC sys.sp_recompile N'dbo.scalar_probe'",
            ScalarEdit::DropProcedure => "DROP PROCEDURE dbo.scalar_probe",
            ScalarEdit::RefreshStatistics => "UPDATE STATISTICS dbo.scalar_rows ix_scalar_bucket WITH FULLSCAN",
            ScalarEdit::EnableQueryStore => {
                "ALTER DATABASE CURRENT SET QUERY_STORE=ON (OPERATION_MODE=READ_WRITE,QUERY_CAPTURE_MODE=ALL)"
            }
            ScalarEdit::FlushQueryStore => "EXEC sys.sp_query_store_flush_db",
        };
        batch(&mut self.application, sql).await;
    }

    pub async fn close(self) -> Result<()> {
        self.application.close().await.map_err(crate::conn::map_error)
    }

    pub async fn selected_query_store_plan(
        &self,
        run: &RecordedRun,
        expected: Option<&NativePlanIdentity>,
    ) -> NativePlanIdentity {
        forcing_metadata::read(self, run, expected).await
    }
}

// The owned table has two indexed columns and one other column: at most three native statistics.
const MAX_FIXTURE_STATISTICS: usize = 3;

pub async fn current_statistics(probe: &mut Probe) -> MssqlStatisticsSnapshot {
    // Use the existing native SQL and decoder, on the same original actor; no collector or session is added.
    let sql = format!("/* culprit */ {}", crate::statistics::select_sql());
    let mut query = tiberius::Query::new(sql);
    query.bind((MAX_FIXTURE_STATISTICS + 1) as i32);
    let sets = query.query(&mut probe.application).await.unwrap().into_results().await.unwrap();
    let [rows] = sets.as_slice() else { panic!("one original native statistics result") };
    assert!(rows.len() <= MAX_FIXTURE_STATISTICS, "the exact statistic must be inside the complete owned roster");
    let matching = rows
        .iter()
        .map(crate::value::from_tds)
        .map(|row| culprit_mssql_knowledge::catalog::statistics::MssqlStatisticsSnapshot::decode(&row).unwrap())
        .filter(|row| row.schema == "dbo" && row.table_name == "scalar_rows" && row.name == "ix_scalar_bucket")
        .collect::<Vec<_>>();
    let [row] = matching.as_slice() else { panic!("one native bucket statistic") };
    assert!(row.properties_available && row.last_updated_without_offset.is_some());
    assert_eq!(row.rows, Some(Counter::new(32_768)));
    assert_eq!(row.rows_sampled, Some(Counter::new(32_768)));
    row.clone()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsedStatistic {
    pub database: String,
    pub schema: String,
    pub table: String,
    pub statistic: String,
    pub updated_without_offset: String,
}
pub fn used_statistic(plan: &MssqlPlan) -> UsedStatistic {
    // The caller first established the pair through the original-native adapter, which requires one
    // unambiguous native statement/QueryPlan. Do not introduce a second statement-selection policy.
    culprit_mssql_portable::plan::xml::read(plan.raw.as_deref().unwrap(), |document| {
        let document = document.unwrap();
        let matching = document
            .descendants()
            .filter(|node| node.tag_name().name() == "StatisticsInfo")
            .filter(|node| {
                node.attribute("Schema") == Some("[dbo]")
                    && node.attribute("Table") == Some("[scalar_rows]")
                    && node.attribute("Statistics") == Some("[ix_scalar_bucket]")
            })
            .collect::<Vec<_>>();
        let [native] = matching.as_slice() else { panic!("one used native bucket statistic") };
        UsedStatistic {
            database: native.attribute("Database").unwrap().into(),
            schema: native.attribute("Schema").unwrap().into(),
            table: native.attribute("Table").unwrap().into(),
            statistic: native.attribute("Statistics").unwrap().into(),
            updated_without_offset: crate::sql_time::native_time(native.attribute("LastUpdate").unwrap()).unwrap(),
        }
    })
}
pub async fn change_forcing(probe: &mut Probe, plan: &NativePlanIdentity, force: bool) {
    let procedure = if force { "sys.sp_query_store_force_plan" } else { "sys.sp_query_store_unforce_plan" };
    let mut query = tiberius::Query::new(format!(
        "/* culprit */ /* fixture owned Query Store change only */ DECLARE @result int;EXEC @result={procedure} @query_id=@P1,@plan_id=@P2;SELECT @result AS command_return;"
    ));
    query.bind(plan.query.query_id.parse::<i64>().unwrap());
    query.bind(plan.plan_id.parse::<i64>().unwrap());
    let rows = query
        .query(&mut probe.application)
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap()
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    let [row] = rows.as_slice() else { panic!("one drained owned forcing command outcome") };
    assert_eq!(row.get::<i32, _>("command_return"), Some(0));
}
