use super::{
    Allocation, LogSamples, Point, allocation_before, bracket, owner_matches, transaction_before, unique_nearest,
};
use crate::{
    activity::{MssqlActivityPoint, reads::held::database_context::fixture as database},
    facts::{MssqlFact, snapshot::FactIn},
    instance::fixture::azure_metadata,
    local_source::Context,
    operations::{
        reads::cleanup::CleanupFamily,
        transactions::{MssqlCleanupHorizon, MssqlCleanupTransaction},
    },
    row::{Val, replace},
    session::scripted::FakeRead,
    test_support::{
        activity::{ActivitySource, frame, idle, receipts, session},
        host::NoRow,
        page_waits::{reference, request},
    },
};
use culprit_check_kit::own_commits::{LogSizeRead, OwnLogGrowth};
use culprit_model::identity::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_model::{
    ActivityKey, Counter, MeasurementScope, NativeActivityIdentity, Result, SourceContinuity, StateSourceCoverage,
    identity::{CaptureIdentity, CaptureRevision},
    time::parse_utc_instant,
};
use culprit_protocol::{
    CollectionTarget, DatasetFields, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext,
    NativeRecordIdentity, ObservedSample, ObservedSourceId, SourcePartition,
    reports::commit_pipeline::CommitPipelineIncrease,
    saved_report::{Kept, OwnRead, ReadBody, ReadRow},
};

#[test]
fn a_tie_at_the_nearest_boundary_never_exposes_an_older_point() {
    for values in [[4, 1, 1], [1, 4, 1], [1, 1, 4]] {
        assert_eq!(unique_nearest(values.into_iter(), |point| Some(*point)), None);
    }
    for values in [[4, 4, 1], [4, 1, 4], [1, 4, 4]] {
        assert_eq!(unique_nearest(values.into_iter(), |point| Some(*point)), Some(1));
    }
}

fn context() -> NativeReadContext {
    let mut identity =
        DatabaseIdentity::server(crate::ID, "sample", "fixture.invalid", 1433, Some("original-database".into()));
    identity.incarnation = Some("controlled-original-database-generation".into());
    let member = SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("original-machine"),
        native: NativeIdentity::new("original-instance"),
    };
    NativeReadContext {
        target: identity.into(),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("original-process".into()) },
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:00.5Z".into(),
        database_writable: None,
    }
}

fn capture(name: &str) -> DiagnosticCaptureRef {
    let capture = DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: name.into(),
            revision: Some(CaptureRevision {
                outbox_id: "example".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        },
        source_scope_id: "1".repeat(64),
        manifest_sha256: "a".repeat(64).into(),
    };
    assert!(capture.is_valid());
    capture
}

fn point<'a>(capture: &'a DiagnosticCaptureRef, at: &str, bytes: u64) -> Point<'a, Allocation> {
    Point {
        capture,
        context: NativeReadContext { observed_from: at.into(), observed_until: at.into(), ..context() },
        bytes: Counter::new(bytes),
        value: Allocation { observed_at: at.into(), database_id: "12".into() },
    }
}

#[test]
fn allocation_growth_uses_the_exact_nearest_pair_and_never_skips_a_decrease() {
    let older = capture("older");
    let last = capture("last");
    let first = capture("first");
    let early = point(&older, "2020-01-01T11:59:30Z", 1);
    let mut before = point(&last, "2020-01-01T11:59:59Z", 9_007_199_254_740_992);
    let after = point(&first, "2020-01-01T12:00:01Z", 9_007_199_254_740_993);
    let at = parse_utc_instant("2020-01-01T12:00:00Z").unwrap();
    let pair = bracket(&[(0, &after), (1, &early), (2, &before)], at, allocation_before).unwrap();
    assert_eq!(pair.bytes, "1");
    assert_eq!(pair.before.capture, &last);
    assert_eq!(pair.after.capture, &first);
    before.bytes = Counter::new(9_007_199_254_740_994);
    assert!(bracket(&[(0, &early), (1, &before), (2, &after)], at, allocation_before).is_none());
    before.bytes = after.bytes;
    assert!(bracket(&[(0, &before), (1, &after)], at, allocation_before).is_none());
}

#[test]
fn endpoint_owner_policy_preserves_unknown_or_changed_role_without_granting_native_admission() {
    let before = context();
    let mut after = before.clone();
    after.observed_from = "2020-01-01T12:00:01Z".into();
    after.observed_until = after.observed_from.clone();
    assert!(before.has_qualified_local_owner());
    assert!(owner_matches(&before, &after));
    assert!(!after.matches_earlier_scope(&before), "quantity policy cannot become native role/admission proof");
    let mut known_before = before.clone();
    known_before.database_writable = Some(true);
    after.database_writable = Some(false);
    assert!(owner_matches(&known_before, &after));
    assert!(!after.matches_earlier_scope(&known_before));
    let mut unidentified = after.clone();
    let CollectionTarget::Database(database) = &mut unidentified.target else { panic!() };
    database.incarnation = None;
    assert!(!owner_matches(&known_before, &unidentified), "route labels cannot replace an original incarnation");
    after.partition = SourcePartition::Target;
    assert!(!owner_matches(&known_before, &after));
}

fn primary() -> NativeReadContext {
    NativeReadContext { database_writable: Some(true), ..context() }
}

/// A session's transaction and the log it had written at this time of the day.
struct Written(&'static str, &'static str, u64);

impl Written {
    fn horizon(&self) -> MssqlCleanupHorizon {
        let Self(id, time, bytes) = *self;
        let transaction = MssqlCleanupTransaction {
            session: session(id),
            transaction: NativeActivityIdentity {
                id: format!("tx-{id}"),
                generation: "2020-01-01T11:50:00.123".into(),
            },
            observed_time_without_offset: format!("2020-01-01T{time}.000"),
            age_seconds: None,
            program: None,
            native_status: None,
            log_record_count: Some(Counter::new(1)),
            log_bytes_used: Some(Counter::new(bytes)),
            begin_lsn: None,
            row_version_participant: false,
            snapshot_isolation: None,
            transaction_sequence_number: None,
            versioning_age_seconds: None,
        };
        assert!(transaction.is_valid());
        MssqlCleanupHorizon { oldest_confirmed: Some(Box::new(transaction)), oldest_unattributed_versioning: None }
    }
}

type Own = FactIn<NoRow>;

/// One capture of the open transactions, with the receipt of its row.
struct Cleanup {
    original: DiagnosticCaptureRef,
    receipt: DiagnosticEvidenceRef,
    context: NativeReadContext,
    source: ObservedSourceId,
    key: String,
    fact: Own,
}

impl Cleanup {
    fn new(position: u32, written: &Written, role: Option<bool>) -> Self {
        let key = position.to_string();
        let at = format!("2020-01-01T{}Z", written.1);
        let native_key = NativeRecordIdentity::Operational { source: "cleanup".into(), key: key.clone() };
        Self {
            original: capture(&format!("read-{position}")),
            receipt: reference(native_key, position),
            context: NativeReadContext {
                observed_from: at.clone(),
                observed_until: at,
                database_writable: role,
                ..context()
            },
            source: ObservedSourceId::new("cleanup"),
            key,
            fact: MssqlFact::MssqlCleanupHorizon(written.horizon()),
        }
    }

    fn read<'a>(&'a self, coverage: &'a StateSourceCoverage, kept: Kept<'a>) -> LogSizeRead<'a, Own> {
        let sample = ObservedSample::plain(&self.source, &self.key, MeasurementScope::Database);
        let read = OwnRead {
            context: self.context.clone(),
            source: "cleanup",
            capture: &self.original,
            dataset: DatasetFields::Cleanup,
            execution: None,
            description: None,
            continuity: &SourceContinuity::Unverified,
            scope: None,
            sources: vec![coverage],
            declared: std::slice::from_ref(coverage),
            records: 1,
            rows: vec![ReadRow { sample, body: ReadBody::Own(&self.fact), receipt: None }],
            kept,
        };
        LogSizeRead { read, context: &self.context, receipts: vec![&self.receipt] }
    }
}

/// Whose log grew around noon and by how much, with the session that this read of the primary shows idle in it.
fn growth(
    reads: &[Written],
    role: Option<bool>,
    coverage: &StateSourceCoverage,
    source: &ActivitySource,
    rows: &[MssqlActivityPoint],
    complete: bool,
) -> Vec<(String, String, Option<ActivityKey>)> {
    let captures: Vec<_> = (0..).zip(reads).map(|(position, read)| Cleanup::new(position, read, role)).collect();
    let sizes: Vec<_> = captures.iter().map(|capture| capture.read(coverage, Kept::Everything)).collect();
    let mut samples = LogSamples::new(&primary(), "2020-01-01T12:00:00Z").unwrap();
    sizes.iter().for_each(|size| samples.observe(size).unwrap());
    let receipts = receipts(source, rows);
    named(samples.increases(&frame(source, rows, &receipts, complete)).unwrap())
}

fn named(increases: impl IntoIterator<Item = CommitPipelineIncrease>) -> Vec<(String, String, Option<ActivityKey>)> {
    let name = |increase| match increase {
        CommitPipelineIncrease::TransactionLogBytes { session, bytes, actor, .. } => {
            (session.id, bytes, actor.map(|producer| producer.actor))
        }
        CommitPipelineIncrease::CatalogLogAllocationBytes { .. } => panic!("no file was read"),
    };
    increases.into_iter().map(name).collect()
}

/// What the engine answers about the two reads of one transaction, before and after the poll.
fn answered(change: impl FnOnce(&mut Cleanup), kept: Kept<'_>) -> Result<usize> {
    let mut before = Cleanup::new(0, &Written("42", "11:59:30", 100), Some(true));
    let after = Cleanup::new(1, &Written("42", "12:00:30", 400), Some(true));
    change(&mut before);
    let covered = |capture: &Cleanup| StateSourceCoverage::collected(capture.source.as_str().into(), 1);
    let coverage = [covered(&before), covered(&after)];
    let sizes = [before.read(&coverage[0], kept), after.read(&coverage[1], Kept::Everything)];
    let source = ActivitySource::read(&primary(), "2020-01-01T12:00:10Z", 0);
    let receipts = receipts(&source, &[]);
    Own::log_growth(&frame(&source, &[], &receipts, true), &sizes).map(|found| named(found).len())
}

#[test]
fn only_whole_captures_of_the_same_database_say_how_much_the_log_grew() {
    assert_eq!(answered(|_| (), Kept::Everything).unwrap(), 1);
    assert_eq!(answered(|_| (), Kept::Unproven).unwrap(), 0, "a row can be missing");
    let restarted = |capture: &mut Cleanup| {
        let SourcePartition::InstanceLocal { epoch, .. } = &mut capture.context.partition else { panic!() };
        *epoch = Some("another process".into());
    };
    assert_eq!(answered(restarted, Kept::Everything).unwrap(), 0);
}

/// The place of a read, as each of two servers records it for one database in Azure. The first one had the database before a
/// failover and the second one has it now.
async fn before_and_after_a_failover(role: &str, shows_its_start: bool) -> [NativeReadContext; 2] {
    let read = async |generation, replica: &str, physical: &str, at: &str| {
        let says = [
            ("updateability", Val::Text(role.into())),
            ("replica_id", Val::Text(replica.into())),
            ("physical_incarnation", Val::Text(physical.into())),
            ("observed_at", Val::Text(at.into())),
        ];
        let row = replace(&replace(&database::row(5), &database::epoch_fields(shows_its_start)), &says);
        let mut io = FakeRead::new(vec![Ok(vec![azure_metadata()]), Ok(vec![row])]).with_generation(generation);
        let context = Context::read(&mut io, "fixture.invalid", 1433).await.unwrap();
        context.require_database().unwrap();
        context.database_read(at).unwrap()
    };
    [
        read(1, "11111111-2222-3333-4444-555555555555", "physical-before", "2020-01-01T11:59:30Z").await,
        read(2, "66666666-7777-8888-9999-000000000000", "physical-after", "2020-01-01T12:00:30Z").await,
    ]
}

/// Without the right to see when its server started, a primary is saved as the same place before and after a failover. Its
/// counters start again there. So only the history that moves with the database may go on, which
/// `after_a_failover_that_nobody_can_see_the_history_goes_on_where_it_stopped` tests.
#[tokio::test]
async fn no_counter_is_compared_over_a_failover_that_nobody_can_see() {
    let at_noon = |read: &NativeReadContext| NativeReadContext {
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:00.5Z".into(),
        ..read.clone()
    };
    let once_more = |first: &NativeReadContext, last: &NativeReadContext| NativeReadContext {
        observed_from: last.observed_from.clone(),
        observed_until: last.observed_until.clone(),
        ..first.clone()
    };
    // The log that one transaction had written, read before and after a poll at noon.
    let are_compared = |poll: &NativeReadContext, [before, after]: [&NativeReadContext; 2]| {
        let mut first = Cleanup::new(0, &Written("42", "11:59:30", 100), Some(true));
        let mut last = Cleanup::new(1, &Written("42", "12:00:30", 400), Some(true));
        (first.context, last.context) = (before.clone(), after.clone());
        let coverage = collected();
        let sizes = [&first, &last].map(|read| read.read(&coverage, Kept::Everything));
        let Some(mut samples) = LogSamples::new(&at_noon(poll), "2020-01-01T12:00:00Z") else { return false };
        sizes.iter().for_each(|size| samples.observe(size).unwrap());
        let points: Vec<_> = samples.transactions.iter().enumerate().collect();
        bracket(&points, samples.at, transaction_before).is_some()
    };

    let [before, after] = before_and_after_a_failover("READ_WRITE", false).await;
    assert_eq!((&before.target, &before.partition), (&after.target, &after.partition), "they look like one place");
    assert!(after.follows_database_read(&before), "the history goes on");
    assert!(!after.matches_earlier_scope(&before) && !after.same_local_database_owner(&before));
    let [shown_before, shown_after] = before_and_after_a_failover("READ_WRITE", true).await;
    // Somebody can grant the right in between, so the poll can know more than the reads around it.
    for poll in [&after, &shown_after] {
        assert!(!are_compared(poll, [&before, &after]));
        assert!(!are_compared(poll, [&before, &once_more(&before, &after)]), "nobody knows that it is the same server");
    }
    assert!(!are_compared(&shown_after, [&shown_before, &shown_after]), "the start says that it is another one");
    assert!(
        are_compared(&shown_before, [&shown_before, &once_more(&shown_before, &shown_after)]),
        "it shows its start"
    );

    // A copy says which one it is, but not whether it was started again in between.
    let [copy, another] = before_and_after_a_failover("READ_ONLY", false).await;
    let later = once_more(&copy, &another);
    assert!(!another.follows_database_read(&copy) && later.follows_database_read(&copy));
    for next in [later, another] {
        assert!(!next.matches_earlier_scope(&copy) && !next.same_local_database_owner(&copy));
    }
}

#[test]
fn a_transaction_without_a_receipt_makes_the_capture_a_broken_one() {
    assert!(answered(|capture| capture.key = "another row".into(), Kept::Everything).is_err());
}

#[test]
fn a_read_of_something_else_never_measures_the_log_of_a_transaction() {
    let version_store = CleanupFamily::Persistent.source().name;
    let renamed = |capture: &mut Cleanup| capture.source = ObservedSourceId::new(version_store);
    assert_eq!(answered(renamed, Kept::Everything).unwrap(), 0);
}

fn collected() -> StateSourceCoverage {
    StateSourceCoverage::collected("cleanup".into(), 1)
}

#[test]
fn log_growth_names_the_idle_session_that_one_complete_read_of_the_primary_shows() {
    let reads = [Written("42", "11:59:30", 100), Written("42", "12:00:30", 400)];
    let holder = [idle("42", "tx-42")];
    let named = |source: &ActivitySource, rows: &[MssqlActivityPoint], complete| {
        let found = growth(&reads, Some(true), &collected(), source, rows, complete);
        assert_eq!((found[0].0.as_str(), found[0].1.as_str(), found.len()), ("42", "300", 1));
        found[0].2.clone()
    };
    let source = ActivitySource::read(&primary(), "2020-01-01T12:00:10Z", 1);
    assert_eq!(named(&source, &holder, true), Some(holder[0].key.clone()));

    assert_eq!(named(&source, &holder, false), None, "a part of the read never came back");
    let mut limited = source.clone();
    limited.snapshot.coverage = StateSourceCoverage::observed(limited.snapshot.coverage.source, 1, false);
    assert_eq!(named(&limited, &holder, true), None, "the server left sessions out");
    let mut replica = source.clone();
    replica.snapshot.database_writable = Some(false);
    assert_eq!(named(&replica, &holder, true), None);
    let late = ActivitySource::read(&primary(), "2020-01-01T12:00:45Z", 1);
    assert_eq!(named(&late, &holder, true), None, "after the log was measured");
    assert_eq!(named(&source, &[idle("42", "tx-43")], true), None, "another transaction");
    assert_eq!(named(&source, &[request("42")], true), None, "the session runs a request");
}

#[test]
fn each_transaction_is_named_only_within_its_own_measurements() {
    let reads = [
        Written("42", "11:59:30", 100),
        Written("43", "11:59:55", 100),
        Written("43", "12:00:05", 200),
        Written("42", "12:00:30", 400),
    ];
    let rows = [idle("42", "tx-42"), idle("43", "tx-43")];
    let source = ActivitySource::read(&primary(), "2020-01-01T12:00:10Z", rows.len());
    let found = growth(&reads, Some(true), &collected(), &source, &rows, true);
    let expected = [("43".to_owned(), "100".to_owned(), None), ("42".into(), "300".into(), Some(rows[0].key.clone()))];
    assert_eq!(found, expected);
}

#[test]
fn a_replica_or_an_incomplete_read_never_measures_a_transactions_log() {
    let reads = [Written("42", "11:59:30", 100), Written("42", "12:00:30", 400)];
    let source = ActivitySource::read(&primary(), "2020-01-01T12:00:10Z", 0);
    let measured = |role, coverage: &StateSourceCoverage| growth(&reads, role, coverage, &source, &[], true).len();
    assert_eq!(measured(Some(true), &collected()), 1);
    assert_eq!(measured(Some(false), &collected()), 0);
    assert_eq!(measured(None, &collected()), 0);
    assert_eq!(measured(Some(true), &StateSourceCoverage::observed("cleanup".into(), 1, false)), 0);
}
