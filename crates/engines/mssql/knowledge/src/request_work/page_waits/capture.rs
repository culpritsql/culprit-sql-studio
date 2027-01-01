//! Only the originally admitted activity population can select paired task reads.
use super::{
    NativePageWaitSnapshot, PageReadOnce, PageWaitAddress, PageWaitObservation, PageWaitRecheck, PageWaitRelation,
    PageWaitRequestState, PageWaitResolution, RequestPageEvidence, UnreadTasks,
};
use crate::activity::reads::held::blocking::RecordedWork;
use crate::read_sources::activity::PAGE_WAIT_TARGETS;
use crate::row::invalid_data;
use culprit_model::{
    ActivityKey, Result, SharedResourceIdentity, SourceFailure, StateSourceCoverage, coverage::WhyPartial, locate_error,
};
use culprit_protocol::activity::{
    ACTIVITY_SESSIONS_SOURCE, ActivityLock, ActivityWaitFocus, AskedChain, RequestPoint, RequestSession,
};
use culprit_protocol::{CollectionSubject, NativeReadContext, SourcePartition, request_work::NativeRequestOrigin};

use crate::request_work::{
    asked_texts::{self, AskedTexts},
    participant::waits_for_its_workers,
};
pub use culprit_mssql_portable::reports::page_holders::{ActivityRequestSelector, AskedRequests};

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

/// How many requests one question names. It stands twice in the file of its capture, and that file has a limit.
pub const MAX_ASKED_REQUESTS: usize = 30;

pub trait ActivityPageRoster: Sized {
    fn is_valid(&self) -> bool;
    fn is_canonical(requests: &[Self]) -> bool;
}

impl ActivityPageRoster for ActivityRequestSelector {
    fn is_valid(&self) -> bool {
        self.key.is_valid() && self.key.request.is_some() && self.statement_identity.is_valid()
    }

    /// A canonical full roster has one statement token per exact native request generation.
    fn is_canonical(requests: &[Self]) -> bool {
        !requests.is_empty()
            && requests.len() <= culprit_protocol::activity::MAX_ACTIVITY_FRAME_OBSERVATIONS
            && requests.iter().all(Self::is_valid)
            && requests.windows(2).all(|pair| pair[0].key < pair[1].key)
    }
}

/// A list that a question can carry. Only a full one leaves anybody out.
pub fn can_be_asked(requests: &AskedRequests) -> bool {
    let named = requests.named.len();
    ActivityRequestSelector::is_canonical(&requests.named)
        && named <= MAX_ASKED_REQUESTS
        && (requests.left_out == 0 || named == MAX_ASKED_REQUESTS)
}

/// The requests of a poll that a question about waiting tasks can name, the one that has waited longest first.
pub struct RequestsOfPoll {
    ranked: Vec<ActivityRequestSelector>,
}

impl RequestsOfPoll {
    /// A request that waits for its own tasks goes before every other one, because only its tasks say what it waits for.
    pub fn of<N, L>(mut requests: Vec<(&RequestPoint<N, L>, ActivityRequestSelector)>) -> Self {
        let waited = |request: &RequestPoint<N, L>| request.wait.as_ref().and_then(|wait| wait.elapsed_ms);
        requests.sort_by(|(left, named), (right, other)| {
            waits_for_its_workers(right)
                .cmp(&waits_for_its_workers(left))
                .then_with(|| waited(right).cmp(&waited(left)))
                .then_with(|| named.key.cmp(&other.key))
        });
        Self { ranked: requests.into_iter().map(|(_, named)| named).collect() }
    }

    pub fn is_empty(&self) -> bool {
        self.ranked.is_empty()
    }

    /// What a question about this request names: itself, and then as many others as there's room for.
    pub fn asked_about(&self, request: &ActivityKey) -> AskedRequests {
        self.asked(Some(request))
    }

    /// What a question about no request in particular names.
    pub fn longest_waits(&self) -> AskedRequests {
        self.asked(None)
    }

    fn asked(&self, about: Option<&ActivityKey>) -> AskedRequests {
        let (own, others): (Vec<_>, Vec<_>) = self.ranked.iter().partition(|named| Some(&named.key) == about);
        let mut named = own.into_iter().chain(others).take(MAX_ASKED_REQUESTS).cloned().collect::<Vec<_>>();
        named.sort_by(|left, right| left.key.cmp(&right.key));
        let left_out = u32::try_from(self.ranked.len() - named.len()).unwrap_or(u32::MAX);
        AskedRequests { named, left_out }
    }

    /// Whether the list is the one that a question about one of its requests names. A selection doesn't say about which.
    pub fn admits(&self, asked: &AskedRequests) -> bool {
        asked.named.iter().any(|request| self.asked_about(&request.key) == *asked)
    }
}

pub enum PagePopulationSelection<'a> {
    None,
    Paired { original: &'a NativeReadContext, requests: &'a [ActivityRequestSelector] },
}

pub enum PagePopulation {
    Database,
    SharedTempdb(SharedResourceIdentity),
    Paired { original: Box<NativeReadContext>, requests: Vec<ActivityRequestSelector> },
    Focused { lookup: Box<PageWaitLookup>, shared: Option<Box<(SharedResourceIdentity, SourcePartition)>> },
}

impl PagePopulation {
    /// Admit a SQL Server page-wait target population from the caller's subject, partition and selection.
    pub fn admit(
        subject: &CollectionSubject,
        partition: Option<&SourcePartition>,
        selection: PagePopulationSelection<'_>,
    ) -> Result<Self> {
        use culprit_model::SharedResourceKind;
        match (subject, selection, partition) {
            (CollectionSubject::Database, PagePopulationSelection::None, None) => Ok(Self::Database),
            (CollectionSubject::Shared { resource }, PagePopulationSelection::None, None)
                if resource.kind == SharedResourceKind::Instance =>
            {
                Ok(Self::SharedTempdb(resource.clone()))
            }
            (_, PagePopulationSelection::Paired { original, requests }, None) if subject.is_where(&original.target) => {
                Ok(Self::Paired { original: Box::new(original.clone()), requests: requests.to_vec() })
            }
            _ => Err(invalid_data()),
        }
    }

    /// Check the selected owner before copying the retained participant or planning any native work.
    pub fn focused<N: RequestSession, L: ActivityLock>(
        subject: &CollectionSubject,
        partition: Option<&SourcePartition>,
        focus: &ActivityWaitFocus<RequestPoint<N, L>>,
        waiters: Option<&AskedChain>,
    ) -> Result<Self> {
        let lookup = || {
            let ran = waiters.map(|others| asked_texts::recorded(focus.participant(), others));
            Ok(PageWaitLookup { ran, ..PageWaitLookup::for_wait(focus)? })
        };
        // A question about a request that a poll of the whole server saw has no run of its own.
        let seen = focus.participant();
        let run = partition.or_else(|| seen.target.shared().map(|_| &seen.partition));
        Self::focused_with(subject, run, focus.is_valid_for(subject), lookup)
    }

    fn focused_with(
        subject: &CollectionSubject,
        partition: Option<&SourcePartition>,
        valid_for_subject: bool,
        resolve_lookup: impl FnOnce() -> Result<PageWaitLookup>,
    ) -> Result<Self> {
        if !valid_for_subject {
            return Err(invalid_data());
        }
        let shared = match (subject, partition) {
            (CollectionSubject::Database, None) => None,
            (CollectionSubject::Shared { resource }, Some(partition))
                if resource.kind == culprit_model::SharedResourceKind::Instance =>
            {
                Some(Box::new((resource.clone(), partition.clone())))
            }
            _ => return Err(invalid_data()),
        };
        Ok(Self::Focused { lookup: Box::new(resolve_lookup()?), shared })
    }
}

pub struct PagePopulationRead {
    pub context: NativeReadContext,
    pub snapshot: NativePageWaitSnapshot,
    pub limited: bool,
    pub unread_counts: Vec<culprit_model::coverage::UnreadCount>,
    pub unfit_rows: Vec<culprit_model::coverage::UnfitRows>,
    pub unread_tasks: Option<UnreadTasks>,
    /// Why those who have waited for long may be missing from a cut list.
    pub long_waits_failure: Option<SourceFailure>,
    pub focus: Option<PageWaitFocusCheck>,
}

/// Page reads establish only a point or a selected roster, never the entire population. `usually` says which of the two, if
/// the read asked for the tasks as well.
pub(super) fn page_coverage(count: u32, usually: WhyPartial, unread: Option<UnreadTasks>) -> StateSourceCoverage {
    let why = match unread {
        Some(UnreadTasks::ManyLockWaits) => WhyPartial::TooCostly,
        Some(UnreadTasks::RightMissing) | None => usually,
    };
    StateSourceCoverage::partial(PAGE_WAIT_TARGETS.id.into(), count, why)
}

/// A page read never covers a whole server, but it sees every waiting task of the requests that it asks about, unless
/// it says why it stopped before that.
fn saw_every_task(sources: &[StateSourceCoverage]) -> bool {
    matches!(sources, [read] if read.source == PAGE_WAIT_TARGETS.id && read.stopped.is_none() && read.error_code.is_none())
}

/// How many tasks of this request waited for a page. The read covers every request of its poll. The number is unknown if
/// the read didn't see all tasks, also when it saw some.
pub fn waiting_tasks<'a, N: RequestSession + 'a, L: ActivityLock + 'a>(
    request: &ActivityKey,
    sources: &[StateSourceCoverage],
    pages: impl IntoIterator<Item = &'a PageWaitObservation<RequestPoint<N, L>>>,
) -> Result<Option<u32>> {
    if !saw_every_task(sources) {
        return Ok(None);
    }
    let own =
        |page: &&PageWaitObservation<RequestPoint<N, L>>| page.request.key == *request && page.task_wait.is_some();
    let tasks = pages.into_iter().filter(own).count();
    u32::try_from(tasks).map(Some).map_err(|_| locate_error!(culprit_protocol::CollectionStop::InvalidPage.error()))
}

impl PagePopulationRead {
    pub fn coverage(&self) -> Result<StateSourceCoverage> {
        let snapshot = &self.snapshot;
        if snapshot.source != PAGE_WAIT_TARGETS.id
            || !snapshot.is_valid()
            || snapshot.observed_from != self.context.observed_from
            || snapshot.observed_until != self.context.observed_until
        {
            return Err(invalid_data());
        }
        let alone = usize::from(self.focus.as_ref().is_some_and(|check| check.page.is_some()));
        let count = u32::try_from(snapshot.observations.len() + alone).map_err(|_| invalid_data())?;
        let failure = self.unread_tasks.and_then(UnreadTasks::failure).or_else(|| self.long_waits_failure.clone());
        let usually = if self.focus.is_some() { WhyPartial::OnlyAsked } else { WhyPartial::OneMoment };
        let mut coverage = page_coverage(count, usually, self.unread_tasks)
            .with_failure(failure)
            .with_unread_counts(self.unread_counts.clone())
            .with_unfit_rows(self.unfit_rows.clone());
        coverage.stopped = self.stopped();
        Ok(coverage)
    }

    /// Row caps take precedence over missing tasks when recording why a page-wait read stopped.
    pub fn stopped(&self) -> Option<culprit_protocol::CollectionStop> {
        if self.limited {
            Some(culprit_protocol::CollectionStop::RowLimit)
        } else {
            self.unread_tasks.map(UnreadTasks::stopped)
        }
    }
}

/// The host authenticates the parent receipt. The reader needs only these original native coordinates.
pub struct PageWaitLookup {
    pub origin: NativeRequestOrigin,
    /// `None` if the server hid it from the poll.
    pub epoch: Option<String>,
    pub query_hash: Option<String>,
    pub wait_type: String,
    pub resource: culprit_model::wait_resources::ObservedWaitResource,
    /// What the poll had recorded of everybody who waited. `None` if nobody asks for their texts.
    pub ran: Option<Vec<RecordedWork>>,
}

impl PageWaitLookup {
    pub fn for_wait<N: RequestSession, L: ActivityLock>(focus: &ActivityWaitFocus<RequestPoint<N, L>>) -> Result<Self> {
        let participant = focus.participant();
        if !focus.is_valid()
            || participant.source != ACTIVITY_SESSIONS_SOURCE
            || participant.target.engine() != crate::ID
        {
            return Err(invalid_data());
        }
        let wait_type =
            participant.original.wait.as_ref().and_then(|wait| wait.native_type.clone()).ok_or_else(invalid_data)?;
        Ok(Self {
            origin: participant.request_origin().into_owned(),
            epoch: participant.epoch.clone(),
            query_hash: participant.original.query_hash.clone(),
            wait_type,
            resource: focus.resource.clone(),
            ran: None,
        })
    }
}

pub struct PageWaitFocusCheck {
    pub observed_from: String,
    pub observed_until: String,
    pub request: PageWaitRequestState,
    pub wait: PageWaitRelation,
    /// The page on its own, if the check couldn't follow the request to it.
    pub page: Option<PageAlone>,
    /// What those who waited had run. `None` if nobody asked.
    pub texts: Option<AskedTexts>,
}

/// What a page is without the request that waited for it.
pub struct PageAlone {
    /// When the request was looked for.
    pub checked_at: String,
    pub address: PageWaitAddress,
    /// `ReadOnce`, or why the page couldn't be read.
    pub resolution: PageWaitResolution,
    pub read: Option<PageReadOnce>,
}

/// A focused recheck is bounded to one coordinator. A later check can
/// supersede that point, so absence at the end does not require an empty read.
pub fn matches_focused_snapshot<D>(
    snapshot: &culprit_protocol::StateSnapshotDescription<D>,
    observed_from: &str,
    observed_until: &str,
) -> bool {
    snapshot.records <= 1
        && snapshot.observed_from == observed_from
        && snapshot.observed_until == observed_until
        && super::validates_target_coverage(&snapshot.sources)
}

impl PageWaitFocusCheck {
    pub fn bind<N: RequestSession + Clone, L: ActivityLock + Clone>(
        self,
        focus: &ActivityWaitFocus<RequestPoint<N, L>>,
        waiters: Option<&AskedChain>,
    ) -> Result<super::focus::ActivityWaitFocusResult<RequestPoint<N, L>>> {
        use super::focus::ActivityWaitFocusResult;
        use culprit_mssql_portable::reports::focus::FocusSourceState;
        let result = ActivityWaitFocusResult {
            waiters: AskedTexts::said(self.texts, focus.participant(), waiters),
            focus: focus.clone(),
            observed_from: self.observed_from,
            observed_until: self.observed_until,
            source: FocusSourceState::Matched,
            request: self.request,
            wait: self.wait,
        };
        if result.is_valid() && result.answers(waiters) { Ok(result) } else { Err(invalid_data()) }
    }

    /// The request as the poll saw it, with what its page belongs to.
    pub fn page_alone<N: RequestSession + Clone, L: ActivityLock + Clone>(
        &mut self,
        focus: &ActivityWaitFocus<RequestPoint<N, L>>,
    ) -> Option<PageWaitObservation<RequestPoint<N, L>>> {
        let page = self.page.take()?;
        Some(PageWaitObservation {
            source: PAGE_WAIT_TARGETS.id.into(),
            observed_from: self.observed_from.clone(),
            observed_until: self.observed_until.clone(),
            request: focus.participant().original.clone(),
            task_wait: None,
            before_check: Some(PageWaitRecheck {
                observed_at: page.checked_at,
                request: self.request,
                wait: self.wait,
            }),
            after_check: None,
            statement_identity: None,
            plan_identity: None,
            resource: focus.resource.clone(),
            observed_address: Some(page.address),
            resolution: page.resolution,
            target: None,
            index_operations: None,
            read_once: page.read,
        })
    }

    pub fn is_valid_after(&self, original_at: &str) -> bool {
        use culprit_model::time::ObservationBounds;
        ObservationBounds::new(original_at, &self.observed_from).is_some()
            && ObservationBounds::new(&self.observed_from, &self.observed_until).is_some()
            && self.request.admits_wait_relation(self.wait)
    }
    pub fn permits_page_lookup(&self, original_at: &str) -> bool {
        self.is_valid_after(original_at) && self.request.permits_page_lookup(self.wait)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activity::MssqlActivityPoint;
    use crate::test_support::page_waits::{holder, request, waiting};
    use culprit_model::DatabaseIdentity;
    use culprit_model::wait_resources::WaitResourceKind;
    use culprit_model::{Counter, ErrorCode, NativeIdentity};
    use culprit_protocol::{CollectionStop, activity::ActivityWait};

    #[test]
    fn an_empty_page_population_keeps_its_own_clock_source_and_stop_reason() {
        let mut read = population_read(true, Some(UnreadTasks::RightMissing));
        let coverage = read.coverage().unwrap();
        assert_eq!(coverage.records, 0);
        assert!(!coverage.complete_scope);
        assert_eq!(coverage.source, PAGE_WAIT_TARGETS.id);
        assert_eq!(coverage.stopped, Some(CollectionStop::RowLimit));
        read.snapshot.observed_until = "2026-01-01T00:00:02Z".into();
        assert!(read.coverage().is_err());
        read.snapshot.observed_until = read.context.observed_until.clone();
        read.snapshot.source = ACTIVITY_SESSIONS_SOURCE.into();
        assert!(read.coverage().is_err());
    }

    #[test]
    fn a_read_saw_every_task_unless_a_limit_or_a_missing_right_stopped_it() {
        for unread in [None, Some(UnreadTasks::RightMissing), Some(UnreadTasks::ManyLockWaits)] {
            for limited in [false, true] {
                let coverage = population_read(limited, unread).coverage().unwrap();
                let saw_every_task = saw_every_task(std::slice::from_ref(&coverage));
                assert_eq!(saw_every_task, !limited && unread.is_none(), "{limited} {unread:?}");
            }
        }
        let unread = StateSourceCoverage::unavailable(PAGE_WAIT_TARGETS.id.into(), ErrorCode::PermissionDenied, None);
        let another = StateSourceCoverage::observed(ACTIVITY_SESSIONS_SOURCE.into(), 0, true);
        for sources in [&[][..], &[unread], &[another]] {
            assert!(!saw_every_task(sources), "{sources:?}");
        }
    }

    #[test]
    fn a_question_names_its_own_request_and_then_the_ones_that_wait_for_their_tasks_and_that_waited_longest() {
        let row = |session: usize, wait: &str, ms: Option<u64>| {
            let mut row = request(&session.to_string());
            row.wait = Some(ActivityWait {
                class: None,
                native_type: Some(wait.into()),
                elapsed_ms: ms.map(Counter::new),
                owners: vec![],
                resources: None,
                identified_resources: vec![],
            });
            row
        };
        let mut rows = vec![row(60, "CXPACKET", Some(1)), row(61, "CXPACKET", None), row(62, "WRITELOG", Some(9_000))];
        rows.extend((100..100 + MAX_ASKED_REQUESTS).map(|session| row(session, "LCK_M_S", Some(session as u64))));
        let poll = |rows: &[MssqlActivityPoint]| {
            let named = |row: &MssqlActivityPoint| ActivityRequestSelector {
                key: row.key.clone(),
                statement_identity: NativeIdentity::new("statement"),
            };
            RequestsOfPoll::of(rows.iter().map(|row| (row, named(row))).collect())
        };
        let sessions = |asked: &AskedRequests| {
            asked.named.iter().map(|named| named.key.session.id.parse::<usize>().unwrap()).collect::<Vec<_>>()
        };
        let all = poll(&rows);
        // Session 101 waited shorter than almost everybody, but the incident is about it.
        let asked = all.asked_about(&rows[4].key);
        assert!(can_be_asked(&asked));
        assert_eq!(asked.left_out, 3);
        assert!([60, 61, 62, 101].iter().all(|session| sessions(&asked).contains(session)), "{:?}", sessions(&asked));
        assert!([100, 102, 103].iter().all(|session| !sessions(&asked).contains(session)), "{:?}", sessions(&asked));
        assert!(all.admits(&asked));
        assert!(all.admits(&all.longest_waits()));
        assert!(!all.admits(&AskedRequests { left_out: 2, ..asked.clone() }));

        let mut another = asked.clone();
        let place = another.named.iter().position(|named| named.key.session.id == "104").unwrap();
        another.named[place] = ActivityRequestSelector { key: rows[5].key.clone(), ..another.named[place].clone() };
        another.named.sort_by(|left, right| left.key.cmp(&right.key));
        assert!(can_be_asked(&another));
        assert!(!all.admits(&another), "a request that waited shorter takes no place");

        let few = poll(&rows[..3]);
        assert_eq!(few.asked_about(&rows[0].key), few.asked_about(&rows[2].key));
        assert_eq!((few.longest_waits().named.len(), few.longest_waits().left_out), (3, 0));
    }

    #[test]
    fn only_a_complete_read_counts_the_waiting_tasks_and_only_those_of_the_request() {
        let page = |session, task: Option<_>| {
            let mut page = waiting::<MssqlActivityPoint>(session, WaitResourceKind::MemoryPage);
            page.task_wait = task;
            page
        };
        let task = || Some(holder().0.task);
        // The request itself waits for a page too, and that is no task of it.
        let pages = [page("61", task()), page("61", None), page("62", task())];
        let of = |pages: &[PageWaitObservation<MssqlActivityPoint>], (limited, hidden)| {
            let coverage = population_read(limited, hidden).coverage().unwrap();
            waiting_tasks(&page("61", None).request.key, &[coverage], pages).unwrap()
        };
        assert_eq!(of(&pages, (false, None)), Some(1));
        assert_eq!(of(&pages[1..], (false, None)), Some(0));
        assert_eq!(of(&[], (false, None)), Some(0));
        let unread = [UnreadTasks::RightMissing, UnreadTasks::ManyLockWaits].map(|reason| (false, Some(reason)));
        for incomplete in unread.into_iter().chain([(true, None)]) {
            assert_eq!(of(&pages, incomplete), None);
            assert_eq!(of(&[], incomplete), None);
        }
    }

    fn population_read(limited: bool, unread_tasks: Option<UnreadTasks>) -> PagePopulationRead {
        PagePopulationRead {
            context: NativeReadContext {
                target: DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None).into(),
                partition: SourcePartition::Target,
                database_writable: Some(true),
                observed_from: "2026-01-01T00:00:00Z".into(),
                observed_until: "2026-01-01T00:00:01Z".into(),
            },
            snapshot: NativePageWaitSnapshot {
                source: PAGE_WAIT_TARGETS.id.into(),
                observed_from: "2026-01-01T00:00:00Z".into(),
                observed_until: "2026-01-01T00:00:01Z".into(),
                observations: Vec::new(),
            },
            limited,
            unread_tasks,
            long_waits_failure: None,
            focus: None,
            unread_counts: Vec::new(),
            unfit_rows: Vec::new(),
        }
    }

    #[test]
    fn a_page_read_says_why_it_lacks_tasks_unless_it_had_too_many_rows() {
        use UnreadTasks::{ManyLockWaits, RightMissing};
        let read = |limited, unread| {
            let coverage = population_read(limited, unread).coverage().unwrap();
            (coverage.stopped, coverage.error_code)
        };
        let denied = Some(culprit_model::ErrorCode::PermissionDenied);
        assert_eq!(read(true, Some(ManyLockWaits)), (Some(CollectionStop::RowLimit), None));
        assert_eq!(read(false, Some(RightMissing)), (Some(CollectionStop::SourceUnavailable), denied));
        assert_eq!(read(false, Some(ManyLockWaits)), (Some(CollectionStop::Pressure), None));
        assert_eq!(read(false, None), (None, None));
    }

    /// Neither is the whole list of who waits for pages. Of a question about one request nobody can expect that.
    #[test]
    fn a_page_read_says_whether_it_was_about_one_request_or_only_one_moment() {
        let asked = || PageWaitFocusCheck {
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:00:01Z".into(),
            request: PageWaitRequestState::SameStatement,
            wait: PageWaitRelation::NoLongerObserved,
            page: None,
            texts: None,
        };
        for (focus, why) in [(None, WhyPartial::OneMoment), (Some(asked()), WhyPartial::OnlyAsked)] {
            let read = PagePopulationRead { focus, ..population_read(false, None) };
            assert_eq!(read.coverage().unwrap().why_partial, Some(why));
        }
    }

    #[test]
    fn page_population_admission_enforces_subject_selection_and_partition_rules() {
        use culprit_model::{
            NativeActivityIdentity, SharedResourceKind,
            wait_resources::{ObservedWaitResource, WaitResourceKind},
        };

        let instance = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("ns"),
            native: NativeIdentity::new("inst"),
        };
        let pool = SharedResourceIdentity { kind: SharedResourceKind::Pool, ..instance.clone() };
        let context = population_read(false, None).context;
        let selector = ActivityRequestSelector {
            key: ActivityKey {
                session: NativeActivityIdentity { id: "51".into(), generation: "1".into() },
                request: Some(NativeActivityIdentity { id: "0".into(), generation: "1".into() }),
                transaction: None,
            },
            statement_identity: NativeIdentity::new("stmt-1"),
        };
        let lookup = || PageWaitLookup {
            origin: culprit_protocol::request_work::RequestOrigin {
                target: &context.target,
                partition: &context.partition,
                database_writable: context.database_writable,
                observed_at: "2026-01-01T00:00:00Z",
                actor: &selector.key,
                statement_identity: Some(&selector.statement_identity),
                code: None,
            }
            .into_owned(),
            epoch: Some("2026-01-01T00:00:00Z".into()),
            query_hash: Some("0x01".into()),
            wait_type: "PAGELATCH_EX".into(),
            resource: ObservedWaitResource { kind: WaitResourceKind::MemoryPage, native: NativeIdentity::new("2:1:1") },
            ran: None,
        };
        let never_lookup = || -> culprit_model::Result<PageWaitLookup> {
            panic!("lookup must not run when subject/selection/partition validation rejects the request")
        };

        assert!(matches!(
            PagePopulation::admit(&CollectionSubject::Database, None, PagePopulationSelection::None).unwrap(),
            PagePopulation::Database
        ));
        assert!(
            PagePopulation::admit(
                &CollectionSubject::Database,
                Some(&SourcePartition::Target),
                PagePopulationSelection::None,
            )
            .is_err()
        );
        assert!(matches!(
            PagePopulation::admit(
                &CollectionSubject::Shared { resource: instance.clone() },
                None,
                PagePopulationSelection::None,
            )
            .unwrap(),
            PagePopulation::SharedTempdb(ref resource) if resource == &instance
        ));
        assert!(
            PagePopulation::admit(
                &CollectionSubject::Shared { resource: pool.clone() },
                None,
                PagePopulationSelection::None,
            )
            .is_err()
        );
        assert!(
            PagePopulation::admit(
                &CollectionSubject::Shared { resource: instance.clone() },
                Some(&SourcePartition::Target),
                PagePopulationSelection::None,
            )
            .is_err()
        );

        let paired = PagePopulationSelection::Paired { original: &context, requests: std::slice::from_ref(&selector) };
        assert!(matches!(
            PagePopulation::admit(&CollectionSubject::Database, None, paired).unwrap(),
            PagePopulation::Paired { ref original, ref requests }
                if original.as_ref() == &context && requests == &vec![selector.clone()]
        ));
        assert!(
            PagePopulation::admit(
                &CollectionSubject::Shared { resource: instance.clone() },
                None,
                PagePopulationSelection::Paired { original: &context, requests: std::slice::from_ref(&selector) },
            )
            .is_err()
        );
        assert!(
            PagePopulation::admit(
                &CollectionSubject::Database,
                Some(&SourcePartition::Target),
                PagePopulationSelection::Paired { original: &context, requests: std::slice::from_ref(&selector) },
            )
            .is_err()
        );

        let focused_db =
            PagePopulation::focused_with(&CollectionSubject::Database, None, true, || Ok(lookup())).unwrap();
        assert!(matches!(
            focused_db,
            PagePopulation::Focused { ref lookup, shared: None } if lookup.wait_type == "PAGELATCH_EX"
        ));
        let shared_partition =
            SourcePartition::InstanceLocal { member: Some(instance.clone()), epoch: Some("1".into()) };
        let focused_shared = PagePopulation::focused_with(
            &CollectionSubject::Shared { resource: instance.clone() },
            Some(&shared_partition),
            true,
            || Ok(lookup()),
        )
        .unwrap();
        assert!(matches!(
            focused_shared,
            PagePopulation::Focused { ref lookup, shared: Some(ref shared) }
                if lookup.wait_type == "PAGELATCH_EX" && **shared == (instance.clone(), shared_partition.clone())
        ));
        assert!(
            PagePopulation::focused_with(
                &CollectionSubject::Database,
                Some(&SourcePartition::Target),
                true,
                never_lookup,
            )
            .is_err()
        );
        assert!(
            PagePopulation::focused_with(
                &CollectionSubject::Shared { resource: instance.clone() },
                None,
                true,
                never_lookup,
            )
            .is_err()
        );
        assert!(
            PagePopulation::focused_with(
                &CollectionSubject::Shared { resource: pool },
                Some(&shared_partition),
                true,
                never_lookup,
            )
            .is_err()
        );
        assert!(PagePopulation::focused_with(&CollectionSubject::Database, None, false, never_lookup,).is_err());
        assert!(
            PagePopulation::focused_with(&CollectionSubject::Database, None, true, || Err(crate::row::invalid_data()),)
                .is_err()
        );
    }
}

#[cfg(test)]
mod read_tests;
