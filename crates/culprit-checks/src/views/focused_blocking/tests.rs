//! What a look at one waiting request says, and which gaps it admits.
use super::*;
use crate::blocking::{from_activity, made_up_engine::ENGINE};
use crate::views::activity_fixture::{Point, Source, frame, owner, quiet, receipts, running, source, waiting};
use culprit_model::{
    NativeIdentity,
    coverage::StateSourceCoverage,
    derived_diagnosis::DerivedLockBasis,
    error::ErrorCode,
    plan::DefinitionPayload,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::activity::{
    ActivityBlockingStatus, ActivityRequestFocus, BlockingClosureDescription, ChainAnswer, ChainMember, HeldLock,
    LockTaker,
};

type Change = fn(&mut Look);
type Report<Progress = ()> = BlockingReport<(), Progress, (), ()>;

pub(super) struct Look {
    binding: FocusedRequestBinding,
    membership: FocusedRequestMembership,
    request_end: BlockingRequestState,
    closure: BlockingClosureStatus,
    edges: Vec<BlockingObservation>,
    complete: bool,
    denied: bool,
    progress: bool,
}

impl Default for Look {
    fn default() -> Self {
        Self {
            binding: FocusedRequestBinding::Matched,
            membership: FocusedRequestMembership::Observed,
            request_end: BlockingRequestState::SameStatement,
            closure: BlockingClosureStatus::Observed,
            edges: vec![edge(owner("8"), true)],
            complete: true,
            denied: false,
            progress: false,
        }
    }
}

fn edge(owner: ActivityWaitOwner, owner_observed: bool) -> BlockingObservation {
    BlockingObservation { waiter: running("7").key, owner, owner_observed }
}

fn prepared(native_id: &str) -> BlockingObservation {
    let owner = ActivityWaitOwner::Transaction { owner: TransactionWaitOwner::Prepared, native_id: native_id.into() };
    edge(owner, false)
}

/// A request, and the idle session it waits for.
fn two() -> [Point; 2] {
    [waiting(running("7"), vec![owner("8")]), quiet("8")]
}

impl Look {
    fn report(self) -> Report {
        self.report_on(&two())
    }

    fn report_on(self, rows: &[Point]) -> Report {
        let progress = self.progress.then(|| Box::new(()));
        self.report_with(rows, progress)
    }

    fn report_with<Progress>(self, rows: &[Point], progress: Option<Box<Progress>>) -> Report<Progress> {
        let mut source = source(rows.len());
        if self.denied {
            let name = source.snapshot.coverage.source.clone();
            source.snapshot.coverage = StateSourceCoverage {
                error_code: Some(ErrorCode::PermissionDenied),
                ..StateSourceCoverage::observed(name, rows.len() as u32, false)
            };
        }
        let seen = if self.complete { rows } else { &rows[..1] };
        let frame = frame(&source, seen, self.complete);
        let result = self.read(&source, rows);
        let maintenance = crate::views::maintenance::explain(&frame, seen).unwrap();
        let closure = FocusedClosure { frame: &frame, result: &result };
        closure.report(self.edges, None, maintenance, progress, (), ()).unwrap()
    }

    pub(super) fn read(&self, source: &Source, rows: &[Point]) -> ActivityBlockingFocusResult<Point> {
        let original = rows[0].clone();
        ActivityBlockingFocusResult {
            chain: Default::default(),
            focus: ActivityRequestFocus {
                parent: receipts(source, rows).remove(0),
                target: source.target.clone(),
                partition: source.partition.clone(),
                database_writable: Some(true),
                source: "fixture-activity".into(),
                epoch: "started".into(),
                original_observed_at: source.snapshot.at.clone(),
                statement_identity: original.statement_identity.clone(),
                original,
            },
            binding: self.binding,
            membership: self.membership,
            request_end: self.request_end,
            closure: BlockingClosureDescription {
                status: self.closure,
                max_lookups: 4,
                max_depth: 3,
                max_participants: 2,
            },
        }
    }

    fn admits(self, limit: &ReportText) -> bool {
        self.report().limitations.contains(limit)
    }
}

/// An incident names this read as its proof. So the operator's store has to show what the server said in it.
#[test]
fn the_store_shows_what_the_server_said_about_a_lock_and_no_sql() {
    let rows = two();
    let source = source(rows.len());
    let mut read = Look::default().read(&source, &rows);
    let published = |read: &ActivityBlockingFocusResult<Point>| {
        let context = read.published_context(&source.snapshot).unwrap();
        serde_json::to_value(context).unwrap()["data"]["locks"].clone()
    };
    assert_eq!(published(&read), serde_json::Value::Null);
    let resource = ObservedWaitResource { kind: WaitResourceKind::DataLock, native: NativeIdentity::new("row 7") };
    let seen_at = source.snapshot.at.clone();
    let said = LockTaker::Statement { basis: DerivedLockBasis::ServerListed };
    let about = |row: &Point| ChainAnswer {
        statement: DefinitionPayload::from_redacted_text("UPDATE orders".into()),
        ..ChainAnswer::about(&ChainMember::of(row))
    };
    let held = HeldLock { seen_at, transaction: "9001".into(), resource, mode: None };
    let head = ChainAnswer { lock: Some(said.clone()), held: Some(held.clone()), ..about(&rows[1]) };
    read.chain.answers = vec![about(&rows[0]), head];
    let shown = published(&read);
    assert_eq!(shown.as_array().unwrap().len(), 1, "nobody asked about the lock of the one that waits");
    assert_eq!(shown[0]["key"], serde_json::to_value(&rows[1].key).unwrap());
    assert_eq!(shown[0]["lock"], serde_json::to_value(&said).unwrap());
    assert_eq!(shown[0]["held"], serde_json::to_value(&held).unwrap());
    assert!(!shown.to_string().contains("UPDATE"));
}

#[test]
fn each_gap_is_admitted_only_where_it_is() {
    let bounds = message!(
        "view.blocking.limit.bounds",
        lookups = MessageValue::Digits("4".into()),
        depth = MessageValue::Digits("3".into()),
        participants = MessageValue::Digits("2".into())
    );
    let limits: [(culprit_model::i18n::Message, Change); 9] = [
        (message!("view.blocking.limit.original_scope"), |look| {
            look.binding = FocusedRequestBinding::UnverifiedOriginalScope;
        }),
        (message!("view.blocking.limit.read"), |look| look.complete = false),
        (message!("view.blocking.limit.visibility"), |look| look.denied = true),
        (bounds, |look| look.closure = BlockingClosureStatus::DepthLimit),
        (message!("view.blocking.limit.owner_context"), |look| look.edges = vec![edge(owner("8"), false)]),
        (message!("view.blocking.limit.self_session"), |look| look.edges = vec![edge(owner("7"), true)]),
        (message!("view.blocking.limit.prepared"), |look| look.edges.push(prepared("0"))),
        (message!("view.blocking.limit.request_end"), |look| look.request_end = BlockingRequestState::Changed),
        (message!("view.maintenance_progress.limit.point"), |look| look.progress = true),
    ];
    for (limit, change) in limits {
        let limit = ReportText::from(limit);
        assert!(!Look::default().admits(&limit), "{limit:?}");
        let mut look = Look::default();
        change(&mut look);
        assert!(look.admits(&limit), "{limit:?}");
    }
    let mut named = Look::default();
    named.edges.push(prepared("42"));
    assert!(!named.admits(&message!("view.blocking.limit.prepared").into()), "its number says which one it is");
}

/// The summary says what is known about the request before it says what blocks it.
#[test]
fn the_summary_says_how_far_the_look_got() {
    use FocusedRequestMembership::{NotObserved, Unavailable};
    let binding = |binding| Look { binding, ..Look::default() };
    let membership = |membership| Look { membership, ..Look::default() };
    let observed = message!("view.blocking.summary.observed", n = 1, count = MessageValue::Digits("1".into()));
    for (look, summary) in [
        (Look::default(), observed),
        (binding(FocusedRequestBinding::ParticipantMissing), message!("view.blocking.summary.missing")),
        (binding(FocusedRequestBinding::ParticipantChanged), message!("view.blocking.summary.changed")),
        (Look { complete: false, ..Look::default() }, message!("view.blocking.summary.read_gap")),
        (membership(Unavailable), message!("view.blocking.summary.unavailable")),
        (membership(NotObserved), message!("view.blocking.summary.not_observed")),
        (
            Look { closure: BlockingClosureStatus::NotRead, ..Look::default() },
            message!("view.blocking.summary.not_read"),
        ),
        (Look { edges: Vec::new(), ..Look::default() }, message!("view.blocking.summary.no_relationships")),
    ] {
        assert_eq!(look.report().summary, ReportText::from(summary));
    }
}

/// The rows of some engines never say whom a session waits for. So only the way the read ended decides it.
#[test]
fn the_head_is_certain_if_the_read_came_to_every_end_whatever_its_row_says() {
    let words = |closure, status| {
        let mut rows = two();
        rows[1].blocking_status = status;
        let source = source(rows.len());
        let frame = frame(&source, &rows, true);
        let look = Look { closure, ..Look::default() };
        let result = look.read(&source, &rows);
        let graph = from_activity(frame.index(), frame.context(), &ENGINE).unwrap().map(Box::new);
        let maintenance = crate::views::maintenance::explain(&frame, &rows).unwrap();
        let closure = FocusedClosure { frame: &frame, result: &result };
        let report = closure.report(look.edges, graph, maintenance, None::<Box<()>>, (), ()).unwrap();
        let chain = report.blocking.unwrap().chains.remove(0);
        assert_eq!(chain.head, "8");
        chain.headline
    };
    use ActivityBlockingStatus::{Known, Unknown};
    let certain = words(BlockingClosureStatus::Observed, Known);
    assert!(!certain.contains("isn't known"), "{certain}");
    assert_eq!(words(BlockingClosureStatus::Observed, Unknown), certain);
    for status in [Known, Unknown] {
        let open = words(BlockingClosureStatus::DepthLimit, status);
        assert_eq!(*open, format!("{} Whether it was waiting itself isn't known.", certain.as_str()));
    }
}

/// Maintenance is part of the report only when one of the requests is maintenance.
#[test]
fn a_report_shows_maintenance_only_when_there_is_some() {
    use culprit_model::dialect::{MaintenanceKind, StatementMaintenance};
    let blocker = |work| {
        let mut point = running("8");
        point.statement_maintenance = Some(work);
        let rows = [waiting(running("7"), vec![owner("8")]), point];
        Look::default().report_on(&rows).maintenance.map(|report| report.maintenance_observations)
    };
    assert_eq!(blocker(StatementMaintenance::OtherStatement), None);
    let rebuild = StatementMaintenance::Maintenance { kind: MaintenanceKind::IndexRebuild };
    assert_eq!(blocker(rebuild), Some(1));
}

/// Two reads that belong together admit an unproven owner of either.
#[test]
fn a_pair_of_reads_admits_an_unproven_owner_of_either() {
    use FocusedRequestBinding::{Matched, UnverifiedOriginalScope};
    let admits = |maintenance, blocking| {
        let look = Look { binding: blocking, ..Look::default() };
        let plain: Report<MaintenanceProgressEntry<(), ()>> = look.report_with(&two(), None);
        let progress: MaintenanceProgressReport<(), ()> = MaintenanceProgressReport {
            source: "fixture-progress".into(),
            context: plain.context.clone(),
            source_state: plain.source_state,
            source_reason: None,
            read_complete: true,
            native_rows: 0,
            observed_rows: 0,
            binding: maintenance,
            membership: FocusedRequestMembership::Observed,
            title: message!("view.blocking.title").into(),
            summary: String::new(),
            limitations: Vec::new(),
            entries: Vec::new(),
        };
        let original = plain.original.clone();
        let pair = paired_report(original, None, progress, plain);
        pair.limitations.contains(&t!("view.blocking.limit.original_scope"))
    };
    assert!(!admits(Matched, Matched));
    assert!(admits(UnverifiedOriginalScope, Matched) && admits(Matched, UnverifiedOriginalScope));
}
