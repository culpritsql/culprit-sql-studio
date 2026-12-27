//! Follows waits for one page from a saved poll to the published finding.
use crate::capture_fixtures::mssql_metadata_queue::{MssqlMetadataQueueCase, mssql_metadata_queue_evidence};
use culprit_checks::ledger::take;
use culprit_core::telemetry::*;
use culprit_model::{
    Counter, MeasurementScope, NativeIdentity, SharedResourceIdentity, SharedResourceKind, StateSourceCoverage,
    cause::CauseIdentity,
    derived_diagnosis::DerivedOutputCoverage,
    ledger::{EarlierPages, HourPage},
    plan::ActivityClient,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    ActivityPopulation, ActivitySnapshotDescription, AnalyzedHour, CollectionTarget, SourcePartition,
    activity::ActivityWait,
};

use super::operational_tests::{RECORDED_AT, after, display, mssql_database_base, policy, seal_operational};

/// A poll of a database, this many minutes after midnight, in which so many sessions of an application wait for a page.
struct Poll<'a> {
    database: &'a str,
    minute: i64,
    page: &'a str,
    sessions: u32,
}

fn instance() -> SharedResourceIdentity {
    SharedResourceIdentity {
        engine: engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("fixture-network"),
        native: NativeIdentity::new("db-host-1"),
    }
}

fn saved(poll: &Poll<'_>, member: Option<SharedResourceIdentity>) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let at = format!("2020-01-01T{:02}:{:02}:00Z", poll.minute / 60, poll.minute % 60);
    let mut source = mssql_database_base(SnapshotDataset::Operational, Vec::new(), 0);
    let CollectionTarget::Database(database) = &mut source.target else { panic!("a database") };
    database.database = poll.database.into();
    // Without the start of the server, a poll can't say that it saw everybody.
    let epoch = Some("started on monday".to_owned());
    // A poll that doesn't name its server is about the database only.
    source.partition = match member {
        Some(member) => SourcePartition::InstanceLocal { member: Some(member), epoch: epoch.clone() },
        None => SourcePartition::Target,
    };
    source.source = "activity".into();
    source.observation = SourceObservation::plain_activity(ActivitySnapshotDescription {
        epoch,
        database_writable: None,
        observed_from: at.clone(),
        at: at.clone(),
        observed_until: at,
        scope: MeasurementScope::Database,
        population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
        native_rows: poll.sessions,
        counted: Default::default(),
        observations: poll.sessions,
        coverage: StateSourceCoverage::collected("activity".into(), poll.sessions),
    });
    let (_, rows) = mssql_metadata_queue_evidence(MssqlMetadataQueueCase::RunningHolder);
    let TelemetryRecord::Activity(first) = &rows[0] else { panic!("a session") };
    let rows = (0..poll.sessions).map(|number| {
        let mut row = (**first).clone();
        row.key.session.id = (60 + number).to_string();
        row.database = Some(poll.database.into());
        row.client = Some(ActivityClient { application: Some("orders-api".into()), user: None, host: None });
        row.waiting_on_lock = Some(false);
        row.wait = Some(ActivityWait {
            class: None,
            identified_resources: vec![ObservedWaitResource {
                kind: WaitResourceKind::MemoryPage,
                native: NativeIdentity::new(poll.page),
            }],
            native_type: Some("PAGELATCH_EX".into()),
            elapsed_ms: Some(Counter::new(3)),
            owners: Vec::new(),
            resources: None,
        });
        TelemetryRecord::Activity(Box::new(row))
    });
    (source, rows.collect())
}

/// Saves the pages as the collector does.
pub(super) fn keep(kept: &mut EarlierPages, hours: Vec<AnalyzedHour>) {
    for AnalyzedHour { page, .. } in hours {
        let same =
            |known: &&mut HourPage| (&known.scope, &known.source, known.hour) == (&page.scope, &page.source, page.hour);
        match kept.hours.iter_mut().find(same) {
            Some(known) => {
                take(known, page);
            }
            None => kept.hours.push(page),
        }
    }
}

struct Published {
    title: String,
    summary: String,
    identity: CauseIdentity,
    rows: usize,
}

/// What the polls say, one after the other. The collector keeps the hours between them.
async fn published(member: Option<SharedResourceIdentity>, polls: &[Poll<'_>]) -> Vec<Vec<Published>> {
    let policy = policy();
    let mut kept = EarlierPages::default();
    let mut said = Vec::new();
    for poll in polls {
        let (source, rows) = saved(poll, member.clone());
        let capture = seal_operational(source, rows).await;
        let original = capture.verified_original().unwrap();
        let (originals, display) = ([&original], display());
        let replayed = policy.replay(&originals, RECORDED_AT, &display, vec![], after(&kept));
        let (output, hours) = replayed.map(|replayed| (replayed.diagnosis, replayed.hours)).unwrap();
        keep(&mut kept, hours);
        output.validate().unwrap();
        assert_eq!(output.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
        let findings = output.findings.iter().map(|row| {
            assert_eq!(row.finding.check, "repeated-wait");
            Published {
                title: row.finding.title.clone(),
                summary: row.finding.summary.clone(),
                identity: row.identity.clone(),
                rows: row.inputs.len(),
            }
        });
        said.push(findings.collect());
    }
    said
}

fn in_tempdb(database: &str, minute: i64) -> Poll<'_> {
    Poll { database, minute, page: "2:1:122", sessions: 5 }
}

fn counts(said: &[Vec<Published>]) -> Vec<usize> {
    said.iter().map(Vec::len).collect()
}

#[tokio::test]
async fn a_page_that_many_sessions_wait_for_is_reported_in_the_third_hour_and_once_an_hour() {
    let polls = [0, 60, 65, 120, 125].map(|minute| in_tempdb("shop", minute));
    let said = published(None, &polls).await;
    assert_eq!(counts(&said), [0, 0, 0, 1, 0]);
    let finding = &said[3][0];
    assert_eq!(
        finding.title,
        "Many sessions waited for page 2:1:122 of tempdb at once in at least 3 of the last 24 hours"
    );
    assert!(finding.summary.contains("most of them came from orders-api"), "{}", finding.summary);
    assert_eq!(finding.rows, 5, "it leads to each session that waited");

    let fewer = [0, 60, 120].map(|minute| Poll { sessions: 4, ..in_tempdb("shop", minute) });
    assert_eq!(counts(&published(None, &fewer).await), [0, 0, 0]);
}

#[tokio::test]
async fn databases_of_one_server_report_a_page_of_tempdb_as_one_cause() {
    let polls = || [("shop", 0), ("stock", 60), ("shop", 120), ("stock", 121), ("stock", 180)];
    let polls = polls().map(|(database, minute)| in_tempdb(database, minute));
    let said = published(Some(instance()), &polls).await;
    assert_eq!(counts(&said), [0, 0, 1, 0, 1], "the hours of both databases count together");
    assert_eq!(said[2][0].identity, said[4][0].identity);

    let own = polls.map(|poll| Poll { page: "7:1:122", ..poll });
    assert_eq!(counts(&published(Some(instance()), &own).await), [0, 0, 0, 0, 1], "each has a page 7:1:122");
}
