use culprit_check_kit::test_support::{
    ScanFixture, findings,
    profile::{PROFILE, capabilities},
};
use culprit_model::{Profile, finding::Finding, profile::CapabilityProfile, resources::SignalUnit};

use super::*;

const GB: f64 = 1024.0 * 1024.0 * 1024.0;
const HOUR: f64 = 3_600.0;

/// Open snapshots, prepared transactions and replication slots each hold a horizon.
static KEEPS_HORIZONS: Profile = Profile {
    capabilities: &CapabilityProfile { cleanup_evidence: CleanupEvidence::TransactionHorizons, ..capabilities(false) },
    ..PROFILE
};
/// One undo history serves every database of the server.
static SHARES_UNDO: Profile = Profile {
    capabilities: &CapabilityProfile { cleanup_evidence: CleanupEvidence::SharedUndoReadViews, ..capabilities(false) },
    ..PROFILE
};
static LOCKS_THE_FILE: Profile = Profile {
    capabilities: &CapabilityProfile { cleanup_evidence: CleanupEvidence::FileLock, ..capabilities(false) },
    ..PROFILE
};
static KEEPS_NOTHING: Profile = Profile {
    capabilities: &CapabilityProfile { cleanup_evidence: CleanupEvidence::Unavailable, ..capabilities(false) },
    ..PROFILE
};

const OWN_WORDS: CleanupWords = CleanupWords {
    title: |session, open| t!("check.held_cleanup.title.uncommitted", session = session, open = open),
    summary: || t!("check.held_cleanup.summary.short"),
};

fn open(seconds: f64) -> OpenTransaction {
    OpenTransaction { session: "77".into(), seconds, ..Default::default() }
}

fn oldest(profile: &'static Profile, transaction: OpenTransaction) -> ScanFixture {
    ScanFixture::of(profile).pressure(|pressure| pressure.oldest_transaction = Some(transaction))
}

fn reported(scan: ScanFixture, retained: Vec<RetainedCleanup>, words: Option<CleanupWords>) -> Vec<Finding> {
    let scan = scan.admit();
    findings(&scan, &HeldCleanupDiagnosis::bind(scan.contributed(retained), words))
}

/// The oldest transaction of an engine that logs changes and keeps row versions.
fn versioned(change: impl FnOnce(&mut OpenTransaction)) -> Vec<Finding> {
    let mut transaction = open(HOUR);
    change(&mut transaction);
    reported(oldest(&PROFILE, transaction), Vec::new(), None)
}

fn retained(holder: OpenTransaction) -> RetainedCleanup {
    RetainedCleanup {
        holder,
        key: "holder-1".into(),
        horizon: CleanupHorizon::Data,
        complete: true,
        tied: 1,
        program: None,
    }
}

fn horizon(change: impl FnOnce(&mut RetainedCleanup)) -> Vec<Finding> {
    let mut row = retained(open(HOUR));
    change(&mut row);
    reported(ScanFixture::of(&KEEPS_HORIZONS), vec![row], None)
}

fn only(found: Vec<Finding>) -> Finding {
    let Ok([finding]) = <[_; 1]>::try_from(found) else { panic!("one holder") };
    finding
}

fn has(finding: &Finding, metric: &str) -> bool {
    finding.metrics.iter().any(|reading| reading.is(metric))
}

fn slot(behind: f64, activity: TransactionActivity) -> OpenTransaction {
    OpenTransaction { holder: CleanupHolder::ReplicationSlot, xid_age: Some(behind), activity, ..open(0.0) }
}

#[test]
fn a_transaction_matters_from_half_an_hour() {
    let severity = |seconds: f64| versioned(|open| open.seconds = seconds).first().map(|finding| finding.severity);
    assert_eq!(severity(1_799.0), None);
    assert_eq!(severity(1_800.0), Some(Severity::Medium));
    assert_eq!(severity(3.0 * HOUR - 1.0), Some(Severity::Medium));
    assert_eq!(severity(3.0 * HOUR), Some(Severity::High));
}

#[test]
fn a_younger_one_matters_when_it_keeps_a_gigabyte_of_versions() {
    let severity = |seconds: f64, gigabytes: f64| {
        let found = versioned(|open| (open.seconds, open.held_bytes) = (seconds, Some(gigabytes * GB)));
        found.first().map(|finding| finding.severity)
    };
    assert_eq!(severity(300.0, 1.0), Some(Severity::Medium));
    assert_eq!(severity(299.0, 1.0), None);
    assert_eq!(severity(300.0, 0.99), None);
    assert_eq!(severity(300.0, 9.9), Some(Severity::Medium));
    assert_eq!(severity(300.0, 10.0), Some(Severity::High));
    // Row versions say nothing about an engine that keeps none.
    let young = OpenTransaction { held_bytes: Some(2.0 * GB), ..open(300.0) };
    assert!(reported(oldest(&LOCKS_THE_FILE, young), Vec::new(), Some(OWN_WORDS)).is_empty());
}

#[test]
fn a_slot_is_judged_by_how_far_behind_it_is() {
    let severity = |behind: f64| {
        let found = horizon(|row| row.holder = slot(behind, TransactionActivity::SlotActive));
        found.first().map(|finding| finding.severity)
    };
    assert_eq!(severity(999_999.0), None);
    assert_eq!(severity(1_000_000.0), Some(Severity::Medium));
    assert_eq!(severity(99_999_999.0), Some(Severity::Medium));
    assert_eq!(severity(100_000_000.0), Some(Severity::High));
    // A session that far behind is judged by how long it has been open.
    let session = |seconds: f64| {
        horizon(|row| row.holder = OpenTransaction { xid_age: Some(100_000_000.0), ..open(seconds) })
            .first()
            .map(|finding| finding.severity)
    };
    assert_eq!((session(60.0), session(HOUR)), (None, Some(Severity::Medium)));
}

#[test]
fn an_open_transaction_says_what_it_keeps() {
    let told = |held: Option<f64>, wrote: Option<bool>, activity: TransactionActivity| {
        let finding = only(versioned(|open| {
            open.held_bytes = held;
            open.wrote = wrote;
            open.activity = activity;
        }));
        let versions = finding.summary.contains("uses row versions");
        let uncommitted = finding.summary.contains("remains uncommitted");
        assert_eq!(!versions && !uncommitted, finding.summary.contains("its age alone"), "{}", finding.summary);
        assert_eq!(held.is_some_and(|bytes| bytes > 0.0), finding.title.contains("version store holds"));
        assert_eq!(held.is_some_and(|bytes| bytes > 0.0), has(&finding, VERSIONS));
        (versions, uncommitted)
    };
    use TransactionActivity::{Reported, Snapshot};
    assert_eq!(told(None, None, Reported), (false, false));
    assert_eq!(told(Some(0.0), Some(false), Reported), (false, false));
    assert_eq!(told(Some(5.0), None, Reported), (true, false));
    assert_eq!(told(None, None, Snapshot), (true, false));
    assert_eq!(told(None, Some(true), Reported), (false, true));
    assert_eq!(told(Some(5.0), Some(true), Reported), (true, true));
    let written = only(versioned(|open| open.wrote = Some(true)));
    assert!(written.title.contains("with uncommitted changes open for"), "{}", written.title);
}

#[test]
fn a_slot_says_which_cleanup_it_holds_and_whether_anyone_reads_it() {
    let told = |catalog_only: bool, activity: TransactionActivity| {
        let holder = OpenTransaction { catalog_only, ..slot(2_000_000.0, activity) };
        only(horizon(|row| row.holder = holder))
    };
    use TransactionActivity::{SlotActive, SlotInactive};
    let read = told(false, SlotActive);
    assert!(read.title.contains("holds VACUUM back by"), "{}", read.title);
    assert!(!read.summary.contains("No consumer was attached"), "{}", read.summary);
    assert!(told(false, SlotInactive).summary.contains("No consumer was attached"));
    assert!(told(true, SlotActive).title.contains("system-catalog cleanup back"));
    // It has no start, so nothing says how long it has been open.
    assert!(!has(&read, OPEN) && has(&read, BEHIND));
    assert!(read.verify[0].contains("no replication slot"), "{}", read.verify[0]);
    let session = only(horizon(|_| ()));
    assert!(has(&session, OPEN) && !has(&session, BEHIND));
    assert!(session.verify[0].contains("the oldest open transaction"), "{}", session.verify[0]);
}

#[test]
fn a_held_horizon_names_its_holder() {
    let idle = |activity| only(horizon(|row| row.holder.activity = activity));
    let forgotten = idle(TransactionActivity::IdleInTransaction);
    assert!(forgotten.title.contains("doing nothing") && forgotten.summary.contains("This one is idle"));
    let busy = idle(TransactionActivity::Running);
    assert!(!busy.title.contains("doing nothing") && !busy.summary.contains("This one is idle"));

    let behind = |behind: Option<f64>| {
        only(horizon(|row| row.holder.xid_age = behind))
            .summary
            .contains("transactions have started since its snapshot")
    };
    assert!(behind(Some(1.0)));
    assert!(!behind(Some(0.0)) && !behind(None));

    let prepared = |program: Option<&str>| {
        only(horizon(|row| {
            row.holder.holder = CleanupHolder::PreparedTransaction;
            row.program = program.map(Into::into);
        }))
    };
    assert!(prepared(None).title.starts_with("Prepared transaction '77'"), "{}", prepared(None).title);
    assert!(prepared(Some("a manager")).summary.contains("It was prepared by a manager."));
    let program = |name: &str| only(horizon(|row| row.program = Some(name.into()))).summary;
    assert!(program("an importer").contains("It comes from an importer."));
    assert!(!program("").contains("It comes from"));
}

#[test]
fn each_retained_horizon_is_a_finding_of_its_own() {
    let found = reported(
        ScanFixture::of(&KEEPS_HORIZONS),
        vec![
            retained(open(HOUR)),
            RetainedCleanup { horizon: CleanupHorizon::Catalog, key: "holder-2".into(), ..retained(open(HOUR)) },
            retained(open(60.0)),
        ],
        None,
    );
    let ids: Vec<_> = found.iter().map(|finding| finding.id.as_str()).collect();
    assert_eq!(ids, ["held-cleanup:holder-1:data", "held-cleanup:holder-2:catalog"]);
    assert!(found.iter().all(|finding| finding.fix.as_ref().unwrap().sql.is_none()), "a session number is reused");
}

#[test]
fn an_incomplete_read_of_the_holders_is_less_certain() {
    let complete = only(horizon(|_| ()));
    assert_eq!(complete.confidence, Confidence::High);
    assert!(!complete.summary.contains("not read completely"));
    let partial = only(horizon(|row| row.complete = false));
    assert_eq!(partial.confidence, Confidence::Medium);
    assert!(partial.summary.contains("not read completely"));
    let tied = |tied: u32| only(horizon(|row| row.tied = tied)).summary.contains("Retainers tied at this horizon");
    assert!(tied(2) && !tied(1));
}

/// An engine without horizons to read can't contribute any.
#[test]
fn only_a_declared_mechanism_is_judged() {
    let scan = ScanFixture::healthy().admit();
    let check = HeldCleanupDiagnosis::bind(scan.contributed(vec![retained(open(HOUR))]), None);
    assert!(check.decide(&scan.scan()).is_err());
    assert!(reported(oldest(&KEEPS_NOTHING, open(HOUR)), Vec::new(), Some(OWN_WORDS)).is_empty());
    // An owner that hasn't said what holds its cleanup reports none of it.
    for profile in [&SHARES_UNDO, &LOCKS_THE_FILE] {
        assert!(reported(oldest(profile, open(HOUR)), Vec::new(), None).is_empty());
        assert_eq!(reported(oldest(profile, open(HOUR)), Vec::new(), Some(OWN_WORDS)).len(), 1);
    }
}

#[test]
fn shared_undo_says_how_long_its_history_is_and_whose_it_is() {
    let shared = |history: Option<f64>, database: Option<&str>| {
        let transaction = OpenTransaction { database: database.map(Into::into), ..open(HOUR) };
        let mut scan = oldest(&SHARES_UNDO, transaction);
        if let Some(length) = history {
            scan = scan.signal("history-length", length, SignalUnit::Count);
        }
        only(reported(scan, Vec::new(), Some(OWN_WORDS)))
    };
    let plain = shared(None, None);
    assert_eq!(plain.summary, "Keep transactions short.");
    assert_eq!(plain.confidence, Confidence::Medium);
    let long = shared(Some(5.0), None).summary;
    assert!(long.contains("The undo history of the whole server is 5 undo logs long now."), "{long}");
    assert_eq!(shared(Some(0.0), None).summary, "Keep transactions short.");
    assert!(shared(None, Some("billing")).summary.contains("It runs in database billing."));
    assert_eq!(shared(None, Some("ORDERS")).summary, "Keep transactions short.", "the scanned database itself");
    let locked = only(reported(oldest(&LOCKS_THE_FILE, open(HOUR)), Vec::new(), Some(OWN_WORDS)));
    assert!(locked.title.starts_with("Session 77 has kept a transaction with uncommitted changes"), "{}", locked.title);
    assert_eq!(locked.confidence, Confidence::High);
}
