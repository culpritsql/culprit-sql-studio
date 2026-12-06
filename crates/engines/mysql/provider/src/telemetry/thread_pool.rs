//! Instance-scoped MariaDB worker admission. Only read the fixed-size group summary.
use super::native;
use crate::{
    connect::{Connector, Flavor, Scope},
    native::{instance, local_context},
    read::{OwnedRead, QueryRead, ReadSession},
};
use culprit_core::telemetry::ReadWorkMetrics;
use culprit_model::{
    Error, ErrorCode, NativeIdentity, ObservationBounds, Result, SharedResourceIdentity, StateSourceCoverage,
};
use culprit_mysql_knowledge::{
    frozen_capture::{FrozenCapture, InstanceCapture},
    galera::MARIADB_SERVER_UID_NAMESPACE,
};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::{collections::BTreeMap, sync::Arc};

use culprit_mysql_knowledge::thread_pool::{
    CONFIGURATION_QUERY, MARIADB_THREAD_POOL_GROUPS, MAX_GROUPS, MariadbThreadGroup, groups_query,
};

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

pub(super) fn source(
    connector: Arc<Connector>,
    expected: SharedResourceIdentity,
    requested: &CollectionBudget,
) -> Result<super::FrozenReader> {
    if expected.namespace != NativeIdentity::new(MARIADB_SERVER_UID_NAMESPACE) {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::message!("collection.unsupported")));
    }
    Ok(Box::new(Reader {
        io: ReadSession::new(connector, requested.intersection(&budget()), Scope::Server),
        owner: None,
        expected,
        limit: requested.max_snapshot_rows,
    }))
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
            return Err(Error::new(ErrorCode::Unsupported, culprit_model::message!("collection.unsupported")));
        }
        let row = native::one(io, CONFIGURATION_QUERY, vec![]).await?;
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
    ) -> Result<(Vec<MariadbThreadGroup>, StateSourceCoverage)> {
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
        let rows = match io.read(&groups_query(), vec![], count as usize).await {
            Err(error) if local_context::unavailable(&error) => {
                return Ok((vec![], StateSourceCoverage::unavailable(source, error.code, None)));
            }
            result => result?,
        };
        let mut records = BTreeMap::new();
        for row in rows {
            let point = MariadbThreadGroup::from_native(&row, count)?;
            if !point.is_valid() || records.insert(point.group, point).is_some() {
                return Err(native::invalid());
            }
        }
        let observed = records.len() as u32;
        Ok((records.into_values().collect(), StateSourceCoverage::observed(source, observed, observed == count)))
    }
}

struct Reader<R> {
    io: R,
    owner: Option<(Pool, String)>,
    expected: SharedResourceIdentity,
    limit: u32,
}

#[async_trait::async_trait]
impl<R: OwnedRead> NativeFrozenCapture for Reader<R> {
    type Frame = FrozenCapture;
    type Work = ReadWorkMetrics;

    async fn observe(&mut self) -> Result<FrozenCapture> {
        let (before, from) = Pool::identify(&mut self.io).await?;
        if before.member.resource != self.expected {
            return Err(CollectionStop::SourceChanged.error());
        }
        let (groups, coverage) = before.capture(&mut self.io, self.limit).await?;
        let (after, until) = Pool::identify(&mut self.io).await?;
        if before != after || ObservationBounds::new(&from, &until).is_none() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let owner = InstanceCapture {
            member: self.expected.clone(),
            process_epoch: local_context::process_epoch(before.member.started_second),
            observed_from: from,
            observed_until: until.clone(),
        };
        self.owner = Some((before, until));
        Ok(FrozenCapture::ThreadPool { owner, groups, coverage })
    }

    async fn verify(&mut self) -> Result<bool> {
        let (after, at) = Pool::identify(&mut self.io).await?;
        Ok(self
            .owner
            .as_ref()
            .is_some_and(|(before, until)| before == &after && ObservationBounds::new(until, &at).is_some()))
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
