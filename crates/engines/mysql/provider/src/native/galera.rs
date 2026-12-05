//! Fixed native status inventory shared by the existing scan and explicit original captures.
//! SHOW reads native metadata/counters only. No FLUSH, configuration change or cluster-address collection.
//! https://mariadb.com/docs/galera-cluster/reference/galera-cluster-status-variables
use super::{instance, invalid, one, text};
use crate::{connect::Flavor, read::QueryRead, rows::Rec};
use culprit_core::{Error, ErrorCode, Result, operations::ClusterHealth, telemetry::*};
use culprit_mysql_knowledge::galera::{GaleraRead, Status as DeclaredStatus, flag};

#[derive(Clone, Debug)]
pub(crate) struct Context {
    pub instance: instance::Identity,
    pub metadata: MariadbGaleraMetadata,
}
impl Context {
    pub(crate) fn same_source(&self, other: &Self) -> bool {
        self.instance == other.instance && self.metadata.enabled == other.metadata.enabled
    }
}
pub(crate) fn supported(flavor: Flavor, version: &str) -> bool {
    use culprit_mysql_knowledge::reads::{Availability, AvailabilityRule, ServerFeatures};
    AvailabilityRule::Galera.available(ServerFeatures {
        flavor: flavor.declaration(),
        version,
        performance_schema: false,
        slow_log_table: false,
        quantile_columns: false,
    }) == Availability::Available
}
pub(crate) fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_core::message!("provider.mysql.galera.unsupported"))
}
pub(crate) async fn context(reader: &mut impl QueryRead) -> Result<Context> {
    let platform = instance::platform(reader).await?;
    if !supported(platform.flavor, &platform.version) {
        return Err(unsupported());
    }
    let configuration = one(
        reader,
        "SELECT @@GLOBAL.server_uid AS server_uid,
        (SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_VARIABLES WHERE VARIABLE_NAME='WSREP_ON') AS wsrep_on,
        DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at",
        vec![],
    )
    .await?;
    let instance = platform.identify(reader, &configuration).await?;
    let metadata = MariadbGaleraMetadata {
        observed_at: text(&configuration, "observed_at")?,
        enabled: flag(configuration.native_text("wsrep_on")?.as_deref())?,
    };
    if !metadata.is_valid() {
        return Err(invalid());
    }
    Ok(Context { instance, metadata })
}

pub(crate) struct Status(DeclaredStatus);

impl Status {
    fn decode(rows: Vec<Rec>, read: GaleraRead) -> Result<Self> {
        DeclaredStatus::decode(
            read,
            rows.into_iter().map(|row| Ok((text(&row, "variable_name")?, row.native_text("value")?))),
        )
        .map(Self)
    }

    pub(crate) fn point(&self, from: &str, until: &str) -> Result<MariadbGaleraPoint> {
        let row = self.0.row()?;
        let details = row.selected.ok_or_else(invalid)?;
        let point = MariadbGaleraPoint {
            observed_from: from.into(),
            observed_until: until.into(),
            available_variables: details.available_variables,
            ready: row.ready,
            connected: row.connected,
            component_status: details.component_status,
            local_state: details.local_state_code,
            local_state_comment: row.local_state,
            cluster_size: details.cluster_size,
            cluster_state_uuid: details.cluster_state_uuid,
            local_state_uuid: details.local_state_uuid,
            node_uuid: details.node_uuid,
            receive_queue: details.receive_queue,
            send_queue: details.send_queue,
            certification_failures: details.certification_failures,
            applier_aborts: details.applier_aborts,
            replays: details.replays,
            local_commits: details.local_commits,
            paused_fraction: details.paused_fraction,
            paused_nanoseconds: details.paused_nanoseconds,
        };
        point.is_valid().then_some(point).ok_or_else(invalid)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn complete(&self) -> bool {
        self.0.complete()
    }
}

async fn status(reader: &mut impl QueryRead, read: GaleraRead) -> Result<Status> {
    Status::decode(reader.read(&read.query(), vec![], read.fields().len() + 1).await?, read)
}

pub(crate) async fn capture_status(reader: &mut impl QueryRead) -> Result<Status> {
    status(reader, GaleraRead::Selected).await
}

pub(crate) async fn scan(reader: &mut impl QueryRead) -> Result<ClusterHealth> {
    let row = status(reader, GaleraRead::Scan).await?.0.row()?;
    Ok(ClusterHealth {
        ready: row.ready,
        connected: row.connected,
        primary_component: row.primary_component,
        local_state: row.local_state,
        flow_control_paused: row.flow_control_paused,
    })
}

#[cfg(test)]
pub(crate) mod tests;
