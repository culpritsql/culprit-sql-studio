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
        // Seven setup statements, three identity/configuration checks of three statements each, and one group read. That one
        // has a value to bind, so it counts twice.
        max_queries: 18,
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
    reads::{
        native,
        session::{QueryRead, Value},
    },
};
use crate::{
    galera::MARIADB_SERVER_UID_NAMESPACE,
    thread_pool::{CONFIGURATION_QUERY, GROUPS_QUERY, MARIADB_THREAD_POOL_GROUPS, MariadbThreadGroup},
};
use culprit_model::{Error, ErrorCode, NativeIdentity, SourceFailure, StateSourceCoverage, coverage::SourcePart};
use culprit_model::{ObservationBounds, Result, SharedResourceIdentity};
use culprit_protocol::CollectionStop;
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
        if !self.groups_visible || self.groups.is_none_or(|groups| groups == 0) {
            return Ok((vec![], StateSourceCoverage::unavailable(source, ErrorCode::Unsupported, None)));
        }
        let limit = limit.min(MAX_GROUPS);
        let asked = limit + 1;
        let rows = match io.read(GROUPS_QUERY, vec![Value::UInt(asked.into())], asked as usize).await {
            Err(error) if local_context::unavailable(&error) => {
                return Ok((
                    vec![],
                    StateSourceCoverage::unavailable(source, SourceFailure::of(&error, PROCESS), None),
                ));
            }
            result => result?,
        };
        // A pool has at least one group. The one of Windows shows none.
        if rows.is_empty() {
            return Ok((vec![], StateSourceCoverage::unavailable(source, ErrorCode::Unsupported, None)));
        }
        let mut groups = rows.iter().map(MariadbThreadGroup::from_native).collect::<Result<Vec<_>>>()?;
        groups.retain(MariadbThreadGroup::is_listed);
        let is_cut = groups.len() > limit as usize;
        groups.truncate(limit as usize);
        groups.sort_by_key(|group| group.group);
        let coverage = StateSourceCoverage::collected(source, groups.len() as u32)
            .with_part(is_cut.then_some(SourcePart::FirstRows { of: None }));
        Ok((groups, coverage))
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
    use crate::reads::{
        native::galera::tests::{UID, context_rows, resource},
        session::Rec,
        testing::{Read, complete},
    };
    use culprit_model::{MissingRight, SourceState};

    fn owner(mode: &str, groups: u32, visible: bool) -> Vec<Result<Vec<Rec>>> {
        let mut replies = context_rows("2026-11-13T10:00:00.123456Z");
        replies[1] = Ok(vec![Rec::from_values(vec![
            ("server_uid", Value::from(UID)),
            ("handling", Value::from(mode)),
            ("groups_configured", Value::from(groups.to_string())),
            ("groups_visible", Value::from(u32::from(visible))),
        ])]);
        replies
    }

    fn group(id: u32) -> Rec {
        group_with(id, 5, true)
    }

    fn group_with(id: u32, queued: u32, is_stalled: bool) -> Rec {
        Rec::from_values(vec![
            ("group_id", id.into()),
            ("active_threads", 1_u32.into()),
            ("standby_threads", 0_u32.into()),
            ("queue_length", queued.into()),
            ("is_stalled", u32::from(is_stalled).into()),
        ])
    }

    /// What the read keeps on such a server, whose groups are `listed`. `None` if it isn't asked for them.
    fn observed(
        (mode, groups, visible): (&str, u32, bool),
        listed: Option<Result<Vec<Rec>>>,
    ) -> (Vec<MariadbThreadGroup>, StateSourceCoverage) {
        let mut replies = owner(mode, groups, visible);
        replies.extend(listed);
        replies.extend(owner(mode, groups, visible));
        let mut reader = Read::with(replies);
        let limit = budget().max_snapshot_rows as usize;
        let (frame, _) = complete(ThreadPool::observe(&mut reader, &resource(), limit)).unwrap();
        assert!(reader.replies.is_empty(), "the server was asked for everything that it had an answer to");
        let FrozenCapture::ThreadPool { groups, coverage, .. } = frame else { panic!("a capture of the pool") };
        (groups, coverage)
    }

    /// So many groups fit into one page of the answer.
    const MOST: u32 = 512;
    const POOL: (&str, u32, bool) = ("pool-of-threads", 4 * MOST, true);

    /// The server puts the group that stands still first.
    #[test]
    fn an_answer_with_too_many_groups_in_trouble_keeps_the_first_ones_and_says_that_it_is_cut() {
        let listed = (0..=MOST).map(|at| group(2 * MOST - at)).collect();
        let (groups, coverage) = observed(POOL, Some(Ok(listed)));
        assert_eq!((groups.len() as u32, coverage.stopped), (MOST, Some(CollectionStop::RowLimit)));
        assert!(!coverage.complete_scope);
        assert!(groups.iter().all(|group| group.stalled_group().is_some() && group.group > MOST));
    }

    /// The groups that take their work come last, so one of them shows that all behind it do too.
    #[test]
    fn one_working_group_at_the_end_of_the_answer_shows_that_the_others_work() {
        let works = (0..MOST - 1).map(|id| group_with(id, 0, false));
        let listed = [group(1_500), group_with(700, 1, false)].into_iter().chain(works).collect();
        let (groups, coverage) = observed(POOL, Some(Ok(listed)));
        assert_eq!(groups.iter().map(|group| group.group).collect::<Vec<_>>(), [700, 1_500]);
        assert!(coverage.fully_observed());
    }

    #[test]
    fn a_missing_right_and_a_server_without_a_pool_are_not_a_pool_that_works() {
        let works = || vec![group_with(0, 0, false), group_with(1, 0, false)];
        for (server, listed, state) in [
            (("one-thread-per-connection", 1, true), None, SourceState::NotApplicable),
            (("pool-of-threads", 2, false), None, SourceState::Unavailable),
            (("pool-of-threads", 0, true), None, SourceState::Unavailable),
            (("pool-of-threads", 2, true), Some(vec![group(0)]), SourceState::Collected),
            (("pool-of-threads", 2, true), Some(works()), SourceState::Empty),
        ] {
            let (_, coverage) = observed(server, listed.map(Ok));
            assert_eq!(coverage.state, state);
            assert!(coverage.stopped.is_none());
        }
        // The pool of Windows has no such groups, which doesn't show that they work.
        let one = ("pool-of-threads", 1, true);
        assert_eq!(observed(one, Some(Ok(vec![]))).1.error_code, Some(ErrorCode::Unsupported));
        let denied = Error::new(ErrorCode::PermissionDenied, "denied");
        let (_, coverage) = observed(one, Some(Err(denied)));
        assert_eq!(coverage.error_code, Some(ErrorCode::PermissionDenied));
        assert_eq!(coverage.missing_right, Some(MissingRight::Named { rights: vec!["PROCESS".into()] }));
    }

    #[test]
    fn caller_limits_survive_the_thread_pool_envelope() {
        let strict =
            CollectionBudget { max_queries: 9, max_snapshot_rows: 2, page_rows: 1, total_timeout_ms: 2000, ..budget() };
        assert_eq!(bounded_budget(&strict), strict);
        assert_eq!(bounded_budget(&CollectionBudget::upper_limits()), budget());
    }
}
