//! Host processors and SQL user schedulers are distinct server-scoped measurements.
pub mod capture;
use crate::resources::processor::Topology;
use crate::row::{integer, invalid_data};
use crate::session::{ReadError, SqlServerSession};
use culprit_model::Result;

pub mod cpu;
pub use cpu::{read_history as read_cpu_history, read_pools as read_cpu_pools};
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
