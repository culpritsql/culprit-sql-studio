//! Instance-scoped MariaDB worker admission. Only read the fixed-size group summary.
use super::{native, shared_instance};
use crate::{
    connect::{Connector, Flavor, Scope},
    native::{instance, local_context},
    read::{OwnedRead, QueryRead, ReadSession},
};
use culprit_core::read_adapter::{FrozenObservation, FrozenSource, ObservationReader};
use culprit_core::{ErrorCode, Result, telemetry::*};
use std::{collections::BTreeMap, sync::Arc};

const MAX_GROUPS: u32 = 128;

pub(super) fn supported(platform: &instance::Platform) -> bool {
    platform.flavor == Flavor::Mariadb && local_context::has_mariadb_uid(&platform.version)
}

pub(super) fn budget() -> CollectionBudget {
    CollectionBudget {
        // Seven setup statements, three identity/configuration checks of three statements each, and one group read.
        max_queries: 17,
        max_snapshot_rows: MAX_GROUPS,
        page_rows: MAX_GROUPS,
        page_bytes: 64 * 1024,
        total_bytes: 512 * 1024,
        statement_timeout_ms: 1000,
        total_timeout_ms: 5000,
        ..Default::default()
    }
}

pub(super) fn source(connector: Arc<Connector>, request: &CollectionRequest) -> Result<Box<dyn TelemetrySource>> {
    let expected = shared_instance(request, SnapshotDataset::Operational)?;
    if expected.namespace != NativeIdentity::new(MARIADB_SERVER_UID_NAMESPACE) {
        return Err(culprit_core::Error::new(ErrorCode::Unsupported, culprit_core::message!("collection.unsupported")));
    }
    let reader =
        Reader { io: ReadSession::new(connector, request.budget.intersection(&budget()), Scope::Server), owner: None };
    Ok(Box::new(FrozenSource::new(reader, request)?))
}

#[derive(PartialEq, Eq)]
struct Pool {
    member: instance::Identity,
    handling: String,
    groups: Option<u32>,
    groups_visible: bool,
}

impl Pool {
    async fn identify(io: &mut impl QueryRead) -> Result<(Self, String)> {
        let platform = instance::platform(io).await?;
        if !supported(&platform) {
            return Err(culprit_core::Error::new(
                ErrorCode::Unsupported,
                culprit_core::message!("collection.unsupported"),
            ));
        }
        let row = native::one(io, "SELECT @@global.server_uid AS server_uid, @@global.thread_handling AS handling,
            (SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_VARIABLES WHERE VARIABLE_NAME='THREAD_POOL_SIZE') AS groups_configured,
            EXISTS(SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA='information_schema' AND TABLE_NAME='THREAD_POOL_GROUPS') AS groups_visible", vec![]).await?;
        let handling = native::text(&row, "handling")?;
        let groups = row
            .native_text("groups_configured")?
            .map(|s| s.parse::<u32>().map_err(|_| native::invalid()))
            .transpose()?;
        let groups_visible = native::flag(&row, "groups_visible")?;
        let member = platform.identify(io, &row).await?;
        Ok((Self { member, handling, groups, groups_visible }, platform.observed_at))
    }

    async fn capture(
        &self,
        io: &mut impl QueryRead,
        limit: u32,
    ) -> Result<(Vec<TelemetryRecord>, StateSourceCoverage)> {
        let source = MARIADB_THREAD_POOL_GROUPS.to_owned();
        if self.handling != "pool-of-threads" {
            return Ok((vec![], StateSourceCoverage::not_applicable(source)));
        }
        let Some(count) = self.groups.filter(|&n| self.groups_visible && n > 0) else {
            return Ok((vec![], StateSourceCoverage::unavailable(source, ErrorCode::Unsupported, None)));
        };
        if count > limit.min(MAX_GROUPS) {
            return Ok((
                vec![],
                StateSourceCoverage::unavailable(source, ErrorCode::Unsupported, Some(CollectionStop::RowLimit)),
            ));
        }
        // The queue-detail table enumerates clients under a group mutex. This summary reads per-group gauges.
        let sql = format!(
            "SELECT GROUP_ID, ACTIVE_THREADS, STANDBY_THREADS, QUEUE_LENGTH, IS_STALLED
            FROM information_schema.THREAD_POOL_GROUPS WHERE GROUP_ID < @@global.thread_pool_size LIMIT {MAX_GROUPS}"
        );
        let rows = match io.read(&sql, vec![], count as usize).await {
            Err(error) if local_context::unavailable(&error) => {
                return Ok((vec![], StateSourceCoverage::unavailable(source, error.code, None)));
            }
            result => result?,
        };
        let mut records = BTreeMap::new();
        for row in rows {
            let group = native::integer(&row, "group_id")?.try_into().map_err(|_| native::invalid())?;
            let point = MariadbThreadGroup {
                group,
                group_count: count,
                active: native::integer(&row, "active_threads")?,
                standby: native::integer(&row, "standby_threads")?,
                queued: native::integer(&row, "queue_length")?,
                stalled: native::flag(&row, "is_stalled")?,
            };
            if records.insert(group, point.into_record()?).is_some() {
                return Err(native::invalid());
            }
        }
        let observed = records.len() as u32;
        Ok((records.into_values().collect(), StateSourceCoverage::observed(source, observed, observed == count)))
    }
}

struct Reader<R> {
    io: R,
    owner: Option<Pool>,
}

#[async_trait::async_trait]
impl<R: OwnedRead> ObservationReader for Reader<R> {
    async fn observe(&mut self, request: &CollectionRequest) -> Result<FrozenObservation> {
        let expected = shared_instance(request, SnapshotDataset::Operational)?;
        let (before, from) = Pool::identify(&mut self.io).await?;
        if &before.member.resource != expected {
            return Err(CollectionStop::SourceChanged.error());
        }
        let (records, coverage) = before.capture(&mut self.io, request.budget.max_snapshot_rows).await?;
        let (after, until) = Pool::identify(&mut self.io).await?;
        if before != after || ObservationBounds::new(&from, &until).is_none() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let description = CollectionDescription {
            target: CollectionTarget::Shared(expected.clone()),
            partition: SourcePartition::InstanceLocal {
                member: Some(expected.clone()),
                epoch: Some(local_context::process_epoch(before.member.started_second)),
            },
            source: MARIADB_THREAD_POOL_GROUPS.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Operational,
                observed_from: from,
                observed_until: until,
                records: records.len() as u32,
                sources: vec![coverage],
            }),
        };
        self.owner = Some(before);
        Ok(FrozenObservation { description, records })
    }

    async fn verify(&mut self, source: &CollectionDescription) -> Result<bool> {
        let (after, at) = Pool::identify(&mut self.io).await?;
        Ok(self.owner.as_ref() == Some(&after)
            && source.observation.snapshot().is_some_and(|s| ObservationBounds::new(&s.observed_until, &at).is_some()))
    }
    fn query_count(&self) -> u32 {
        self.io.query_count()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.io.read_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

#[cfg(test)]
mod tests;
