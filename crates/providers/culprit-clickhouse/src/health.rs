//! The scan and scheduled capture use the same declared read and native row decoder.
use crate::client::{Client, invalid_response};
use culprit_clickhouse_knowledge::{
    evidence::ClickHouseObservation,
    reads::{self, DeclaredRead, Identity, Read, Window},
};
use culprit_core::Result;

pub(crate) struct Capture {
    pub rows: Vec<ClickHouseObservation>,
    pub complete: bool,
}

pub(crate) async fn capture(
    read: &Read,
    client: &Client,
    owner: &Identity,
    window: &Window,
    limit: u32,
) -> Result<Capture> {
    async fn collect<D: DeclaredRead>(
        read: &Read,
        client: &Client,
        owner: &Identity,
        window: &Window,
        limit: u32,
    ) -> Result<Capture>
    where
        D::DriverRow: Into<ClickHouseObservation>,
    {
        let params = read.health_parameters(window, limit).ok_or_else(invalid_response)?;
        let rows = client.rows::<D::DriverRow>(read.statements[0], params).await?;
        let (rows, complete) = reads::finish_health(read, rows, owner, limit)?;
        Ok(Capture { rows, complete })
    }

    macro_rules! dispatch {
        ($($marker:ident),+ $(,)?) => {
            $(
                if read.source.name == reads::$marker::READ.source.name {
                    return collect::<reads::$marker>(read, client, owner, window, limit).await;
                }
            )+
        };
    }
    dispatch!(
        NodeMinutes,
        ActivityMinutes,
        DiskSpace,
        PartMinutes,
        ViewEvents,
        WorkerExecutions,
        DistributedRegressions,
        ExecutionPressure,
        Failures,
        Parts,
        Merges,
        Mutations,
        Replicas,
        ReplicationQueue,
        DistributionQueue,
        AsyncInserts,
    );
    Err(invalid_response())
}
