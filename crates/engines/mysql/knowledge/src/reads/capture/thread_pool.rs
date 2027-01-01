//! The groups of a MariaDB server's worker pool, and who runs a statement in those that stand still.
use crate::{
    frozen_capture::{FrozenCapture, GroupSessionsRead, InstanceCapture},
    instance::{PLATFORM_SQL, process_started_sql},
    own_scans::ServerAnalysis,
    read_request::A_SERVER,
    reads::{
        Approval, Captures, CapturesOf, DeclaredRecipe, FillsDataset, Flavor, OnStandby, OwnRead, ReadId, Recipe,
        Records, Repeats,
        capture::{instance::InstanceQuery, profile::Approved, recipes::rights::PROCESS},
        native::{self, instance, local_context},
        session::{QueryRead, SESSION_SETUP_QUERIES, Value, missing_reason},
    },
    thread_pool::{
        CONFIGURATION_QUERY, GROUPS_QUERY, MARIADB_THREAD_POOL_GROUPS, MAX_GROUPS, MariadbThreadGroup,
        sessions::{self, SOURCE, ThreadGroupSession},
    },
};
use culprit_model::{
    Error, ErrorCode, ErrorDetail, ObservationBounds, Result, SharedResourceIdentity, SourceFailure,
    StateSourceCoverage,
    coverage::{SourcePart, WhyPartial},
    derived_diagnosis::EvidenceUse,
};
use culprit_protocol::{CollectionBudget, CollectionStop, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};

pub fn supported(platform: &instance::Platform) -> bool {
    platform.flavor == Flavor::Mariadb && local_context::has_mariadb_uid(&platform.version)
}

pub fn budget() -> CollectionBudget {
    CollectionBudget {
        // Seven setup statements, three identity/configuration checks of three statements each, and one group read. If a group
        // stands still, one more asks who runs in it, and a third one if the login may not read Performance Schema. These
        // three have values to bind, so each counts twice. If the question about the sessions reaches a limit, the rest needs
        // another connection with its own setup.
        max_queries: 22 + SESSION_SETUP_QUERIES,
        max_snapshot_rows: MAX_GROUPS,
        page_rows: MAX_GROUPS,
        page_bytes: sessions::ANSWER_BYTES,
        total_bytes: 512 * 1024,
        statement_timeout_ms: 1000,
        total_timeout_ms: 5000,
        ..Default::default()
    }
}

fn bounded_budget(request: &CollectionBudget) -> CollectionBudget {
    request.intersection(&budget())
}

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

/// Who runs a statement in the groups that stand still. `room` is how many rows the capture can still take.
async fn sessions(
    io: &mut impl QueryRead,
    groups: &[MariadbThreadGroup],
    room: usize,
) -> Result<Option<GroupSessionsRead>> {
    let Some(asked) = sessions::bound_groups(&sessions::asked(groups)) else { return Ok(None) };
    let mut answer = Err(native::invalid());
    for with_application in [true, false] {
        let values = asked.iter().map(|group| Value::UInt((*group).into())).collect();
        answer = io.read(&sessions::query(with_application), values, sessions::MOST).await;
        if !matches!(&answer, Err(error) if local_context::unavailable(error)) {
            break;
        }
    }
    let rows = match answer {
        Ok(rows) => rows,
        Err(error) => {
            return unanswered(error).map(|coverage| Some(GroupSessionsRead { sessions: vec![], coverage }));
        }
    };
    let mut sessions: Vec<_> = rows.iter().flat_map(ThreadGroupSession::from_native).collect();
    let is_unclear = sessions.len() < rows.len();
    let is_cut = sessions.len() > room;
    sessions.truncate(room);
    let coverage = StateSourceCoverage::collected(SOURCE.into(), sessions.len() as u32)
        .with_part(is_cut.then_some(SourcePart::FirstRows { of: None }));
    let coverage = if is_unclear { coverage.partial_at_least(WhyPartial::NotUnderstood) } else { coverage };
    Ok(Some(GroupSessionsRead { sessions, coverage }))
}

/// The groups are whole without their sessions, and they open the incident. So an error only costs this one answer, unless
/// the connection is lost or nobody waits for the read any more.
fn unanswered(error: Error) -> Result<StateSourceCoverage> {
    let stopped = match &error.detail {
        Some(ErrorDetail::CollectionStopped(stop)) => Some(*stop),
        _ => None,
    };
    let failure = SourceFailure::of(&error, PROCESS);
    if !local_context::unavailable(&error) && stopped != Some(CollectionStop::ByteLimit) {
        missing_reason(error)?;
    }
    Ok(StateSourceCoverage::unavailable(SOURCE.into(), failure, stopped))
}

pub struct ThreadPool;

impl DeclaredRecipe for ThreadPool {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mariadb.thread-pool"),
        version: 2,
        purpose: RecipePurpose::Baseline,
        // A group of workers that stands still stops everybody's work at once.
        repeats: Repeats::EverySeconds(60),
        approval: Approval::Measured(Approved::MARIADB),
        on_standby: OnStandby::Answers,
        rights: PROCESS,
        limit: bounded_budget,
        statements: |_| {
            let started = process_started_sql(Flavor::Mariadb);
            let mut statements = vec![PLATFORM_SQL.into(), CONFIGURATION_QUERY.into(), started, GROUPS_QUERY.into()];
            statements.extend([true, false].map(sessions::query));
            Ok(statements)
        },
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        vec![crate::reads::Recording::in_trouble("11.8.9-MariaDB", "ThreadPoolGroupStalled")]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "group": 1, "seen": { "query": "7001", "session": "43" } })
    }
}

impl OwnRead for ThreadPool {
    const SUBJECTS: &'static [RecipeSubject] = A_SERVER;
    const SOURCES: &'static [&'static str] = &[MARIADB_THREAD_POOL_GROUPS, SOURCE];
}

impl FillsDataset for ThreadPool {
    const CAPTURES: Captures<Self> =
        Captures { of: CapturesOf::THIS, name: MARIADB_THREAD_POOL_GROUPS, records: Records::Nothing, history: None };
    // An incident starts when one of its groups stands still.
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
}

impl InstanceQuery for ThreadPool {
    type Context = (Pool, String);

    fn is_offered(platform: &instance::Platform) -> bool {
        supported(platform)
    }

    fn row_limit(budget: &CollectionBudget) -> usize {
        budget.max_snapshot_rows as usize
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
        let running = sessions(reader, &groups, limit.saturating_sub(groups.len())).await?;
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

        let running = running.map(Box::new);
        Ok((FrozenCapture::ThreadPool { owner, groups, coverage, running }, (before, until)))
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
    use crate::thread_pool::sessions::tests::session;
    use culprit_model::{
        MissingRight, SourceState,
        error::{DatabaseCode, DatabaseFailure},
    };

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
        server: (&str, u32, bool),
        listed: Option<Result<Vec<Rec>>>,
    ) -> (Vec<MariadbThreadGroup>, StateSourceCoverage) {
        let is_still = |group: &Rec| group.unsigned("is_stalled").unwrap() == Some(1);
        let asks = matches!(&listed, Some(Ok(groups)) if groups.iter().any(is_still));
        let (groups, coverage, _) = observed_with(server, listed, asks.then(|| Ok(vec![])));
        (groups, coverage)
    }

    /// `sessions` are the answers to who runs a statement in the groups that stand still.
    fn observed_with(
        (mode, groups, visible): (&str, u32, bool),
        listed: Option<Result<Vec<Rec>>>,
        sessions: impl IntoIterator<Item = Result<Vec<Rec>>>,
    ) -> (Vec<MariadbThreadGroup>, StateSourceCoverage, Option<GroupSessionsRead>) {
        let mut replies = owner(mode, groups, visible);
        replies.extend(listed);
        replies.extend(sessions);
        replies.extend(owner(mode, groups, visible));
        let mut reader = Read::with(replies);
        let limit = budget().max_snapshot_rows as usize;
        let (frame, _) = complete(ThreadPool::observe(&mut reader, &resource(), limit)).unwrap();
        assert!(reader.replies.is_empty(), "the server was asked for everything that it had an answer to");
        let FrozenCapture::ThreadPool { groups, coverage, running, .. } = frame else {
            panic!("a capture of the pool")
        };
        (groups, coverage, running.map(|read| *read))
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
        assert!(groups.iter().all(|group| group.stands_still() && group.group > MOST));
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

    /// The groups are complete without the sessions, so the end of an incident never waits for them.
    #[test]
    fn a_login_without_performance_schema_still_learns_who_has_the_threads_and_a_refusal_names_the_right() {
        let denied = || Err(Error::new(ErrorCode::PermissionDenied, "denied"));
        let one = ("pool-of-threads", 4, true);
        let ask = |answers: Vec<Result<Vec<Rec>>>| {
            let (groups, coverage, running) = observed_with(one, Some(Ok(vec![group(1)])), answers);
            assert!(groups.len() == 1 && coverage.fully_observed());
            running.unwrap()
        };
        let found = || Ok(vec![session(5, 90_000, "SELECT 1")]);
        for answers in [vec![found()], vec![denied(), found()]] {
            let running = ask(answers);
            assert!(running.coverage.fully_observed() && running.sessions[0].seen.session == "5");
        }
        let refused = ask(vec![denied(), denied()]).coverage;
        assert_eq!(refused.error_code, Some(ErrorCode::PermissionDenied));
        assert_eq!(refused.missing_right, Some(MissingRight::Named { rights: vec!["PROCESS".into()] }));
        let (.., nobody_asked) = observed_with(one, Some(Ok(vec![group_with(1, 0, true)])), []);
        assert!(nobody_asked.is_none(), "no request waits in the group");
    }

    /// The groups open the incident, so nothing that goes wrong with the second question may cost them.
    #[test]
    fn a_question_about_the_sessions_that_fails_leaves_the_groups_and_says_why() {
        let one = ("pool-of-threads", 4, true);
        let database = |code, kind, number: Option<u32>| Error::database(code, kind, number.map(DatabaseCode::Number));
        let ended = database(ErrorCode::Timeout, DatabaseFailure::Timeout, Some(1969));
        for (error, code) in [
            (CollectionStop::TimedOut.error(), ErrorCode::Timeout),
            (ended, ErrorCode::Timeout),
            (CollectionStop::ByteLimit.error(), CollectionStop::ByteLimit.error().code),
        ] {
            let (groups, coverage, running) = observed_with(one, Some(Ok(vec![group(1)])), [Err(error)]);
            assert!(groups[0].stands_still() && coverage.fully_observed());
            let running = running.unwrap();
            assert!(running.sessions.is_empty() && running.coverage.state == SourceState::Unavailable);
            assert_eq!(running.coverage.error_code, Some(code));
        }
        for error in [
            database(ErrorCode::ConnectionFailed, DatabaseFailure::Unavailable, None),
            CollectionStop::CancellationUnconfirmed.error(),
            CollectionStop::Cancelled.error(),
        ] {
            assert!(unanswered(error.clone()).is_err(), "{error:?} ends the whole read");
        }
    }

    #[test]
    fn a_session_that_cannot_be_read_costs_neither_the_groups_nor_the_other_sessions() {
        let one = ("pool-of-threads", 4, true);
        let not_logged_in = session(9, 95_000, Value::Null).with_fields(&[("query_id", "0".into())]);
        let without_a_time = session(13, 0, "SELECT 1").with_fields(&[("running_ms", Value::Null)]);
        let answer = Ok(vec![not_logged_in, session(5, 90_000, "SELECT 1"), without_a_time]);
        let (groups, coverage, running) = observed_with(one, Some(Ok(vec![group(1)])), [answer]);
        assert!(groups[0].stands_still() && coverage.fully_observed());
        let running = running.unwrap();
        assert_eq!(running.sessions.iter().map(|row| row.seen.session.as_str()).collect::<Vec<_>>(), ["5"]);
        assert_eq!((running.coverage.state, running.coverage.records), (SourceState::Partial, 1));
        assert!(running.coverage.missing_rows_message().is_some());
    }

    #[test]
    fn caller_limits_survive_the_thread_pool_envelope() {
        let strict =
            CollectionBudget { max_queries: 9, max_snapshot_rows: 2, page_rows: 1, total_timeout_ms: 2000, ..budget() };
        assert_eq!(bounded_budget(&strict), strict);
        assert_eq!(bounded_budget(&CollectionBudget::upper_limits()), budget());
    }
}
