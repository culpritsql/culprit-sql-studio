//! Host processors and SQL user schedulers are distinct server-scoped measurements.
pub mod capture;
use crate::capture_recipes::{CaptureLimit, Reader, Selects};
use crate::dataset::{MssqlDataset, PlainSubject, SAMPLES, Unscoped, UnscopedRead};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{
    Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, OnStandby, OwnRead, ReadId, Recipe, Repeats,
    WithoutRights,
};
use crate::resources::processor::{
    MSSQL_CPU_HISTORY_SOURCE, MSSQL_CPU_POOLS_SOURCE, PROCESSOR_TOPOLOGY_SOURCE, Topology,
};
use crate::resources::processor_capture::ProcessorRead;
use crate::row::{integer, invalid_data};
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::{ReadError, SqlServerSession};
use culprit_model::{Result, SharedResourceKind, derived_diagnosis::EvidenceUse};
use culprit_protocol::{DatasetFields, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};

pub mod cpu;
pub use cpu::{read_history as read_cpu_history, read_pools as read_cpu_pools};

/// The processor time of one SQL Server process, of its resource pools and of its machine.
pub struct ProcessCpu;

impl DeclaredRecipe for ProcessCpu {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.process-cpu"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: crate::platform::BOXED_EDITIONS,
        rights: crate::rights::BOXED_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Inclusive(|caller| ProcessorRead::ProcessCpu.budget(caller)),
        cost: Cost::Unmeasured("not measured yet"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::Instance]),
            statements: |_, _| Ok(vec![topology_sql(true), cpu::native::pool_sql(), cpu::native::history_sql()]),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        use cpu::native::fixture::{history_row, pool_row};
        vec![vec![
            (&["s.online_schedulers"], vec![fixture::row()]),
            (&["AS pool_cpu_rows"], vec![pool_row()]),
            (&["AS cpu_record"], vec![history_row()]),
        ]]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "process_utilization": "10", "system_idle": "50", "record_ms_ticks": "400" })
    }
}

impl OwnRead for ProcessCpu {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Native(MssqlDataset::ProcessCpu));
    const SOURCES: &'static [&'static str] =
        &[PROCESSOR_TOPOLOGY_SOURCE, MSSQL_CPU_POOLS_SOURCE, MSSQL_CPU_HISTORY_SOURCE];
    const READER: Reader = Reader::Processors;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for ProcessCpu {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: SAMPLES,
        plain_subject: PlainSubject::Instance,
        complete_without_scope: true,
        unscoped: Unscoped::Always(UnscopedRead::Processor(ProcessorRead::ProcessCpu)),
        answered_by: None,
        read_by: ScanUse::EvidenceOnly(EvidenceUse::Report),
    };
}

/// Counts a node by its first scheduler. `COUNT(DISTINCT)` would sort, and this also explains a server without memory.
pub fn topology_sql(include_process_cpu: bool) -> String {
    let cpu = if include_process_cpu { cpu::columns() } else { String::new() };
    format!(
        r#"SELECT /* culprit */ i.cpu_count AS host_processors,s.online_schedulers,s.numa_nodes{cpu}
 FROM sys.dm_os_sys_info i CROSS JOIN (
 SELECT COUNT_BIG(*) AS online_schedulers,
  ISNULL(SUM(CASE WHEN earlier.node IS NULL THEN CAST(1 AS bigint) ELSE 0 END),0) AS numa_nodes
 FROM sys.dm_os_schedulers o OUTER APPLY (SELECT TOP (1) e.parent_node_id AS node FROM sys.dm_os_schedulers e
  WHERE e.status=N'VISIBLE ONLINE' AND e.scheduler_id<o.scheduler_id AND e.parent_node_id=o.parent_node_id) earlier
 WHERE o.status=N'VISIBLE ONLINE' AND o.scheduler_id<1048576
 ) s OPTION(MAXDOP 1,LOOP JOIN)"#
    )
}

pub async fn read<R: SqlServerSession>(reader: &mut R, include_process_cpu: bool) -> Result<Topology> {
    let rows = reader.query(&topology_sql(include_process_cpu), vec![], 2).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(invalid_data()) };
    Topology::new(
        integer(row, "host_processors")? as u64,
        integer(row, "online_schedulers")? as u64,
        integer(row, "numa_nodes")? as u64,
        if include_process_cpu { cpu::decode(row)? } else { None },
    )
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
mod tests;
