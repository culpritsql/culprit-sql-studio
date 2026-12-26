use crate::reads::{
    Flavor,
    native::{instance, local_context},
};
use crate::thread_pool::MAX_GROUPS;
use culprit_protocol::CollectionBudget;
pub fn supported(platform: &instance::Platform) -> bool {
    platform.flavor == Flavor::Mariadb && local_context::has_mariadb_uid(&platform.version)
}

pub fn budget() -> CollectionBudget {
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

pub fn bounded_budget(request: &CollectionBudget) -> CollectionBudget {
    request.intersection(&budget())
}

use super::{instance::InstanceQuery, recipes::rights::PROCESS};
use crate::{
    frozen_capture::{FrozenCapture, InstanceCapture},
    reads::{native, session::QueryRead},
};
use crate::{
    galera::MARIADB_SERVER_UID_NAMESPACE,
    thread_pool::{CONFIGURATION_QUERY, MARIADB_THREAD_POOL_GROUPS, MariadbThreadGroup, groups_query},
};
use culprit_model::{Error, ErrorCode, NativeIdentity, SourceFailure, StateSourceCoverage};
use culprit_model::{ObservationBounds, Result, SharedResourceIdentity};
use culprit_protocol::CollectionStop;
use std::collections::BTreeMap;
#[derive(PartialEq, Eq)]
pub struct Pool {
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
                return Ok((
                    vec![],
                    StateSourceCoverage::unavailable(source, SourceFailure::of(&error, PROCESS), None),
                ));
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

pub struct ThreadPool;
impl InstanceQuery for ThreadPool {
    type Context = (Pool, String);
    fn budget(requested: &CollectionBudget) -> CollectionBudget {
        bounded_budget(requested)
    }
    fn validate(expected: &SharedResourceIdentity) -> Result<()> {
        if expected.namespace != NativeIdentity::new(MARIADB_SERVER_UID_NAMESPACE) {
            return Err(Error::new(ErrorCode::Unsupported, culprit_model::message!("collection.unsupported")));
        }
        Ok(())
    }
    async fn observe(
        reader: &mut impl QueryRead,
        expected: &SharedResourceIdentity,
        limit: usize,
    ) -> Result<(FrozenCapture, Self::Context)> {
        let (before, from) = Pool::identify(reader).await?;
        if before.member.resource != *expected {
            return Err(CollectionStop::SourceChanged.error());
        }
        let (groups, coverage) = before.capture(reader, u32::try_from(limit).map_err(|_| native::invalid())?).await?;
        // Nobody polls a server by itself, so this read has to say whether its queues are those of another process.
        let coverage = coverage.with_server_start(local_context::started_at(before.member.started_second));
        let (after, until) = Pool::identify(reader).await?;
        if before != after || ObservationBounds::new(&from, &until).is_none() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let owner = InstanceCapture {
            member: expected.clone(),
            process_epoch: local_context::process_epoch(before.member.started_second),
            observed_from: from,
            observed_until: until.clone(),
        };

        Ok((FrozenCapture::ThreadPool { owner, groups, coverage }, (before, until)))
    }
    async fn verify(reader: &mut impl QueryRead, before: &Self::Context) -> Result<bool> {
        let (before, until) = before;
        let (after, at) = Pool::identify(reader).await?;
        Ok(before == &after && ObservationBounds::new(until, &at).is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn caller_limits_survive_the_thread_pool_envelope() {
        let strict =
            CollectionBudget { max_queries: 9, max_snapshot_rows: 2, page_rows: 1, total_timeout_ms: 2000, ..budget() };
        assert_eq!(bounded_budget(&strict), strict);
        assert_eq!(bounded_budget(&CollectionBudget::upper_limits()), budget());
    }
}
