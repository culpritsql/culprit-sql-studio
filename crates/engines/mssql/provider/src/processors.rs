//! Host processors and SQL user schedulers are distinct server-scoped measurements.
use crate::read::{NativeRead, ReadError, ReadSession, integer, invalid_data};
use culprit_model::{Coverage, Result};
use culprit_mssql_knowledge::resources::processor::Topology;
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};

mod cpu;
#[cfg(test)]
pub(crate) use cpu::native::tests as cpu_test_support;
pub(crate) use cpu::{read_history as read_cpu_history, read_pools as read_cpu_pools};
fn topology_sql(include_process_cpu: bool) -> String {
    let cpu = if include_process_cpu { cpu::columns() } else { String::new() };
    format!(
        r#"SELECT /* culprit */ i.cpu_count AS host_processors,s.online_schedulers,s.numa_nodes{cpu}
 FROM sys.dm_os_sys_info i CROSS JOIN (
 SELECT COUNT_BIG(*) AS online_schedulers,COUNT_BIG(DISTINCT parent_node_id) AS numa_nodes
 FROM sys.dm_os_schedulers WHERE status=N'VISIBLE ONLINE' AND scheduler_id<1048576
 ) s OPTION(MAXDOP 1)"#
    )
}

pub(crate) async fn read<R: NativeRead>(reader: &mut R, include_process_cpu: bool) -> Result<Topology> {
    let rows = reader.query(&topology_sql(include_process_cpu), vec![], 2).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(invalid_data()) };
    Topology::new(
        integer(row, "host_processors")? as u64,
        integer(row, "online_schedulers")? as u64,
        integer(row, "numa_nodes")? as u64,
        if include_process_cpu { cpu::decode(row)? } else { None },
    )
}
pub(crate) async fn collect(
    pool: std::sync::Arc<crate::conn::Pool>,
    probe: &crate::probe::Probe,
    coverage: &mut Coverage,
) -> Option<Topology> {
    let mut reader = ReadSession::new(pool, CollectionBudget::default());
    let result = read(&mut reader, crate::instance::supports_profile(probe.engine_edition, probe.major)).await;
    let result = if reader.close().await == SourceShutdown::Unconfirmed {
        Err(CollectionStop::CancellationUnconfirmed.error())
    } else {
        result
    };
    let result = result.map_err(|error| {
        if error.code == culprit_model::ErrorCode::PermissionDenied {
            error.with_hint(probe.grant_hint())
        } else {
            error
        }
    });
    coverage.read(&crate::sources::PROCESSOR_TOPOLOGY, result)
}

#[cfg(test)]
pub(crate) mod tests;
