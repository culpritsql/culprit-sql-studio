//! What Culprit collects either reaches a check, or the engine says why not.
use crate::capture_fixtures::MssqlFact;
use culprit_checks::ledger::Taken;
use culprit_core::{
    Observation, ObservationBody,
    analysis::Pipeline,
    facts::EngineFact,
    retained_synthesis::collected_evidence::{captures_of, is_shared, supplied},
    telemetry::*,
};
use culprit_model::{
    CheckEngines, Counter, DatabaseIdentity, Engine, EngineId, MeasurementScope, NativeIdentity,
    SharedResourceIdentity, SharedResourceKind, StateSourceCoverage,
    catalog::{NativeCatalogCounters, NativeCatalogDefinition},
    check_evidence::CheckStatus,
    derived_diagnosis::{DerivedOutputCoverage, EvidenceUse},
    ledger::{EarlierPages, HourPage},
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    resources::{DataIoAccounting, ResourceLimitBasis, SequenceCapacity},
    runtime_measurement::MeasurementValue,
    t,
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::focused_recipe;
use culprit_mysql_knowledge::facts::MysqlFact;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    AnalyzedHour, CollectionTarget, IncidentDatabaseSelector, SampleHistoryDescription, SourcePartition,
    saved_scan::{CaptureSubject, OnlyLive, RowUse, RowsBySource, SavedSource, ScanUse},
};
use culprit_yugabyte_knowledge::evidence::{
    YB_SERVERS_METRICS_SOURCE, YB_TERMINATED_QUERIES_SOURCE, YsqlTerminationObservation, YugabyteFact,
    ysql_operational_source,
};
use culprit_yugabyte_portable::reports::{QueryTermination, TerminationReason};
use std::collections::{BTreeMap, BTreeSet};

use super::operational_tests::{
    RECORDED_AT, after, display, mssql_database_base, policy, seal_between, seal_operational,
};
use crate::capture_fixtures::{
    cleanup::{CleanupCase, cleanup_evidence},
    replication::{ReplicationCase, read_at, replication_evidence},
    resource_io::resource_io_evidence,
    suspect_pages::{SuspectPageHistoryCase, suspect_page_history_evidence},
};

fn collection(selector: &RecipeSelector) -> TelemetryCollection {
    match selector {
        RecipeSelector::Collection(collection) | RecipeSelector::Source { collection, .. } => *collection,
        RecipeSelector::Focused(kind) => match kind {
            FocusedRecipeKind::Blocking => TelemetryCollection::Activity,
            FocusedRecipeKind::MaintenanceProgress => {
                TelemetryCollection::Snapshot(SnapshotDataset::MaintenanceProgress)
            }
            FocusedRecipeKind::CurrentRequestWork | FocusedRecipeKind::RecordedExecution => {
                TelemetryCollection::Snapshot(SnapshotDataset::CurrentRequestWork)
            }
            FocusedRecipeKind::Mssql(kind) => TelemetryCollection::Snapshot(SnapshotDataset::Native(
                NativeDataset::Mssql(focused_recipe::rules(*kind).dataset),
            )),
        },
    }
}

/// A server that belongs to nobody.
fn server(engine: EngineId, kind: SharedResourceKind) -> SharedResourceIdentity {
    let namespace = NativeIdentity::new("fixture-network");
    SharedResourceIdentity { engine, kind, namespace, native: NativeIdentity::new("db-host-1") }
}

/// What a recipe collects, and the engine's answer for it. A recipe that takes a database or a server has one for each.
pub(super) struct Answer {
    pub(super) recipe: String,
    pub(super) source: SavedSource<NativeDataset>,
    subject: CaptureSubject,
    pub(super) of_the_engine: ScanUse<()>,
    pub(super) rows: RowsBySource,
}

pub(super) fn answers(engine: Engine) -> Vec<Answer> {
    let recipes = crate::registry::registration(engine.id()).unwrap().telemetry_recipes().to_vec();
    assert!(!recipes.is_empty(), "{} has no recipes", engine.id());
    let captures = captures_of(&engine.id());
    let mut answers = Vec::new();
    for recipe in recipes {
        let Some(source) = SavedSource::of(collection(&recipe.selector)) else { continue };
        for subject in [CaptureSubject::OneDatabase, CaptureSubject::WholeServer] {
            if recipe.subjects.iter().any(|taken| CaptureSubject::of_recipe(taken) == subject) {
                let of_the_engine = captures.use_in_scan(source, subject);
                let rows = captures.rows(source, subject);
                answers.push(Answer { recipe: recipe.id.to_string(), source, subject, of_the_engine, rows });
            }
        }
    }
    answers
}

#[test]
fn every_recipe_of_every_engine_reaches_a_check_or_says_why_not() {
    // Captures that could give findings and that the checks beside them don't read yet. There are none, and no name can
    // be added: a new capture comes with its check, or with the reason why it needs none.
    const AWAITS_CHECK: &[(&str, &[&str])] = &[];

    // These describe a whole server or pool, and no check judges one by them. The capture publishes that as the reason.
    const NO_CHECK_OF_A_SERVER: &[&str] = &[
        "mssql.instance-wait-counters",
        "mssql.pool-operational",
        "mssql.pool-wait-counters",
        "mssql.resource-pool-settings",
        "mssql.shared-operational",
    ];
    // Checks that judge a whole server, with the captures that they read for that. Some of them take any measurement, so
    // their declaration doesn't say which captures those are. That of a check with a read of its own does, and it isn't here.
    const JUDGES_A_SERVER: &[(&str, &[&str])] = &[
        ("checkpoint-pressure", &["postgres.instance-operational"]),
        ("cluster-health", &["mariadb.galera", "mysql.group-replication"]),
        ("deadlocks", &["mssql.system-health-deadlocks"]),
        ("slow-storage", &["postgres.instance-operational"]),
        ("tier-limit", &["mssql.managed-instance-resource-history", "mssql.pool-resource-history"]),
    ];
    let listed = |check: &str| JUDGES_A_SERVER.iter().find(|(listed, _)| *listed == check).map(|(_, recipes)| *recipes);

    let (roster, pipeline) = (culprit_portable_roster::builtin_roster(), Pipeline::builtin());
    let some_server = server(engine_ids::POSTGRES, SharedResourceKind::Instance);
    let judges = pipeline.checks().iter().filter(|check| check.judges(Some(&some_server)));
    let judges: Vec<_> = judges.map(|check| (check, check.info_in(CheckEngines::Admitted(&roster)))).collect();
    let (mut wrong, mut awaits) = (Vec::new(), Vec::new());
    let (mut no_check_of_a_server, mut judged) = (Vec::new(), BTreeSet::new());
    for engine in roster.engines() {
        for Answer { recipe, source, subject, of_the_engine, .. } in answers(engine) {
            let whole_server = subject == CaptureSubject::WholeServer;
            match of_the_engine {
                ScanUse::NotCollected => wrong.push(format!("{recipe} is collected, but its engine says it never is")),
                ScanUse::Shared if !is_shared(source) => wrong.push(format!("the host has no branch for {recipe}")),
                ScanUse::AwaitsCheck(checks) => awaits.push((recipe, checks)),
                ScanUse::EvidenceOnly(EvidenceUse::SharedResource) => no_check_of_a_server.push(recipe),
                ScanUse::Read(()) | ScanUse::Shared if whole_server => {
                    let (brings, _) = supplied(engine, source, subject);
                    let reads = judges.iter().filter(|(check, info)| {
                        let is_about_it = listed(&info.id).is_none_or(|recipes| recipes.contains(&&*recipe));
                        is_about_it && info.engines.contains(&engine.id()) && check.reads(&brings)
                    });
                    let before = judged.len();
                    judged.extend(reads.map(|(_, info)| (info.id.to_string(), recipe.clone())));
                    if judged.len() == before {
                        wrong.push(format!("no check judges a server by {recipe}"));
                    }
                }
                ScanUse::Read(()) | ScanUse::Shared | ScanUse::EvidenceOnly(_) => {}
            }
        }
    }
    for (check, recipes) in JUDGES_A_SERVER {
        let gone = recipes.iter().filter(|recipe| !judged.contains(&(check.to_string(), recipe.to_string())));
        wrong.extend(gone.map(|recipe| format!("{check} doesn't judge a server by {recipe}")));
    }
    let never = judges.iter().filter(|(_, info)| !judged.iter().any(|(check, _)| *check == *info.id));
    wrong.extend(never.map(|(_, info)| format!("{} judges a server, and no capture of one is for it", info.id)));
    awaits.sort();
    no_check_of_a_server.sort();
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert_eq!(no_check_of_a_server, NO_CHECK_OF_A_SERVER);

    let awaits: Vec<(&str, Vec<&str>)> =
        awaits.iter().map(|(recipe, checks)| (&**recipe, checks.iter().map(|check| &**check).collect())).collect();
    let expected: Vec<_> = AWAITS_CHECK.iter().map(|(recipe, checks)| (*recipe, checks.to_vec())).collect();
    assert_eq!(awaits, expected);
}

/// A capture can have many sources, and a check that reads one of them says nothing about the others. So each source of
/// a capture that a check reads has an answer of its own, by the declaration of the read.
#[test]
fn every_source_of_a_capture_that_the_checks_read_reaches_one_or_says_why_not() {
    // Rows that are saved and that could give findings. No name can be added: a new source comes with its check, or with
    // the reason why it needs none. A line without a check is a source that no check exists for.
    const AWAITS_CHECK: &[(&str, &str, &[&str])] = &[("yugabyte", "pg_stat_database", &[])];

    let roster = culprit_portable_roster::builtin_roster();
    let pipeline = Pipeline::builtin();
    let (mut wrong, mut awaits) = (Vec::new(), BTreeMap::new());
    for engine in roster.engines() {
        let id = engine.id();
        let read = answers(engine).into_iter().filter(|one| matches!(one.of_the_engine, ScanUse::Read(())));
        for Answer { recipe, source, subject, rows, .. } in read {
            if rows.is_empty() {
                wrong.push(format!("{recipe} is read, and its engine names no source of it"));
            }
            // One source has the answer of its capture.
            if rows.len() < 2 {
                continue;
            }
            let (brings, delivers) = supplied(engine, source, subject);
            // A check that reads the capture and lacks something else that it needs never runs on it.
            let judges = |name: &str| {
                pipeline.checks().iter().any(|check| {
                    let info = check.info_in(CheckEngines::Admitted(&roster));
                    let has_all = info.requires.iter().all(|capability| delivers.contains(capability));
                    *info.id == *name && info.engines.contains(&id) && check.reads(&brings) && has_all
                })
            };
            for (name, used) in rows {
                match used {
                    None => wrong.push(format!("nobody decided about {name} in {recipe}")),
                    Some(RowUse::Judged([])) => wrong.push(format!("no check is named for {name} in {recipe}")),
                    Some(RowUse::Judged(checks)) => {
                        let never = checks.iter().filter(|check| !judges(check));
                        wrong.extend(never.map(|check| format!("{check} can't judge {recipe}, which has {name}")));
                    }
                    Some(RowUse::EvidenceOnly(_)) => {}
                    Some(RowUse::AwaitsCheck(checks)) => {
                        awaits.insert((id.to_string(), name), checks.to_vec());
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    let awaits: Vec<_> = awaits.iter().map(|((engine, name), checks)| (&**engine, *name, checks.as_slice())).collect();
    assert_eq!(awaits, AWAITS_CHECK);
}

/// A check runs only where the capture with its evidence also supplies what it needs. Otherwise each capture says that
/// the check is unavailable, and nobody notices that it always is.
#[test]
fn what_a_check_needs_comes_with_a_capture_of_its_engine_or_says_why_not() {
    let roster = culprit_portable_roster::builtin_roster();
    let pipeline = Pipeline::builtin();
    let (mut without, mut wrong) = (Vec::new(), Vec::new());
    for engine in roster.engines() {
        let id = engine.id();
        let judged =
            answers(engine).into_iter().filter(|one| matches!(one.of_the_engine, ScanUse::Read(()) | ScanUse::Shared));
        let captures: Vec<_> = judged.map(|one| supplied(engine, one.source, one.subject)).collect();
        for check in pipeline.checks() {
            let info = check.info_in(CheckEngines::Admitted(&roster));
            for &capability in info.requires.iter().filter(|_| info.engines.contains(&id)) {
                let brought =
                    captures.iter().any(|(brings, delivers)| check.reads(brings) && delivers.contains(&capability));
                match (brought, captures_of(&id).only_live(capability)) {
                    (true, Some(reason)) => wrong.push(format!("{} runs on {id} in spite of {reason:?}", info.id)),
                    (false, None) => without.push(format!("{} on {id} needs {capability:?}", info.id)),
                    (true, None) | (false, Some(_)) => {}
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(without.is_empty(), "no capture brings it, and nothing says why: {without:#?}");
}

/// Whoever adds a capture that reads the audit trail takes back the sentence that only a scan does.
#[test]
fn no_capture_brings_a_source_that_only_a_scan_reads() {
    use culprit_check_kit::evidence::requirements::Requirement;
    let name = culprit_model::posture::AUDIT_TRAIL_SOURCE;
    assert!(OnlyLive::of_source(name).is_some());
    let roster = culprit_portable_roster::builtin_roster();
    for engine in roster.engines() {
        for Answer { recipe, source, subject, rows, .. } in answers(engine) {
            let (brings, _) = supplied(engine, source, subject);
            assert!(!brings.is_for(&[Requirement::Source(name)]), "{recipe}");
            assert!(rows.iter().all(|(read, _)| *read != name), "{recipe}");
        }
    }
}

/// The reason why a check never runs on a saved capture stands beside the check, in each capture that it's about.
#[tokio::test]
async fn a_check_that_needs_a_log_of_the_application_says_so_in_a_capture() {
    let (found, status, reason) =
        judged_after("repeated-request", None, mysql_transaction("REPEATABLE READ", 60)).await;
    assert_eq!((found.len(), status), (0, CheckStatus::Unavailable));
    assert_eq!(reason, t!("collection.only_live.application_log"));
}

pub(super) type Capture = (CollectionDescription, Vec<TelemetryRecord>);

/// The state of the findings after the whole way of a capture, and the checks that found something.
async fn published((source, records): Capture) -> (DerivedOutputCoverage, Vec<String>) {
    let capture = seal_operational(source, records).await;
    let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    output.validate().unwrap();
    let checks = output.findings.iter().map(|row| row.finding.check.to_string()).collect();
    (output.description.output_coverage.findings, checks)
}

#[tokio::test]
async fn a_capture_that_no_check_reads_publishes_the_reason() {
    let capture = |dataset| {
        let sources = vec![StateSourceCoverage::collected("fixture-source".into(), 0)];
        (mssql_database_base(dataset, sources, 0), vec![])
    };
    let native = |dataset| SnapshotDataset::Native(NativeDataset::Mssql(dataset));

    let (memory, found) = published(capture(native(MssqlDataset::MemoryFailures))).await;
    assert_eq!(memory, DerivedOutputCoverage::EvidenceOnly { used_for: EvidenceUse::Incidents });
    assert!(found.is_empty());
}

/// Two of the four pages in the list are still damaged. The other two were restored or repaired.
#[tokio::test]
async fn saved_damaged_pages_are_reported_until_somebody_repairs_them() {
    use culprit_mssql::suspect_pages::{self, PageDamage, SuspectPage};
    let judged = async |case, damaged: &[(u32, PageDamage)]| {
        let (source, mut rows) = suspect_page_history_evidence(case);
        for row in &mut rows {
            let saved = suspect_pages::recorded_sample(row.operational().unwrap()).unwrap();
            let mut pages = saved.row.clone();
            pages.pages = damaged
                .iter()
                .map(|(page_id, damage)| SuspectPage {
                    file_id: 1,
                    page_id: *page_id,
                    damage: *damage,
                    last_reported_time_without_offset: "2019-12-30T15:00:00.123".into(),
                    minutes_ago: Some(2_340),
                })
                .collect();
            let saved = suspect_pages::sample(pages, saved.observed_at.clone()).unwrap();
            let (source, key) = (saved.source.as_str().to_owned(), saved.key.clone());
            let fact = crate::capture_fixtures::MssqlFact::from(saved);
            *row = TelemetryRecord::Operational(culprit_core::Observation::engine_sample(source, key, fact.into()));
        }
        judged_after("damaged-pages", None, (source, rows)).await
    };

    let pages = [(118, PageDamage::BadChecksum), (7, PageDamage::ReadFailed)];
    let (found, status, _) = judged(SuspectPageHistoryCase::Active, &pages).await;
    assert_eq!((found.as_slice(), status), (&["shop has 2 damaged pages".to_owned()][..], CheckStatus::Findings));

    for quiet in [SuspectPageHistoryCase::Empty, SuspectPageHistoryCase::RepairedOnly] {
        let (found, status, _) = judged(quiet, &[]).await;
        assert_eq!((found.len(), status), (0, CheckStatus::Assessed), "{quiet:?}");
    }
    let (found, status, _) = judged(SuspectPageHistoryCase::Denied, &[]).await;
    assert_eq!((found.len(), status), (0, CheckStatus::InsufficientEvidence));
}

#[tokio::test]
async fn a_saved_postgres_slot_is_reported_only_while_it_holds_cleanup_back() {
    let (coverage, found) = published(cleanup_evidence(CleanupCase::TiedRetention)).await;
    assert_eq!(coverage, DerivedOutputCoverage::Evaluated);
    assert!(!found.is_empty() && found.iter().all(|check| check == "held-cleanup"), "{found:?}");

    let (coverage, found) = published(cleanup_evidence(CleanupCase::QualifiedEmptyRetention)).await;
    assert_eq!(coverage, DerivedOutputCoverage::Evaluated);
    assert!(found.is_empty(), "{found:?}");
}

/// A saved list of open transactions with one that is this old.
fn mysql_transaction(isolation: &str, seconds: u64) -> Capture {
    const SOURCE: &str = culprit_mysql_knowledge::operations::TRANSACTIONS;
    let (mut source, _) = cleanup_evidence(CleanupCase::QualifiedEmptyRetention);
    source.target = DatabaseIdentity::server(engine_ids::MYSQL, "shop", "mysql.example.invalid", 3306, None).into();
    let snapshot = source.observation.snapshot().unwrap().clone();
    source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        records: 1,
        sources: vec![StateSourceCoverage::collected(SOURCE.into(), 1)],
        ..snapshot
    });
    let scope = MeasurementScope::Server;
    let gauge = |name: &str, value, unit| NativeCounterSample::gauge(name, value, unit, scope, SOURCE, name);
    let transaction = NativeCounterSet {
        identity: NativeIdentity::new("transaction-1"),
        scope,
        counters: vec![
            gauge("age_ms", seconds * 1000, CounterUnit::Milliseconds),
            gauge("rows_modified", 3, CounterUnit::Count),
        ],
        properties: [("isolation_level".into(), isolation.into()), ("session_id".into(), "42".into())].into(),
        ratios: vec![],
        ratio_gaps: vec![],
    };
    let row = Observation::from_counters(SOURCE, transaction).unwrap();
    (source, vec![TelemetryRecord::Operational(row)])
}

#[tokio::test]
async fn a_saved_mysql_transaction_is_reported_when_it_is_old_and_surely_keeps_a_read_view() {
    for (isolation, seconds, expected) in [
        ("REPEATABLE READ", 2 * 3600, true),
        ("REPEATABLE READ", 60, false),
        // Whether a statement ran isn't saved, and only a running one keeps a read view here.
        ("READ COMMITTED", 2 * 3600, false),
    ] {
        let (coverage, found) = published(mysql_transaction(isolation, seconds)).await;
        assert_eq!(coverage, DerivedOutputCoverage::Evaluated, "{isolation}, {seconds} s");
        assert_eq!(found.iter().any(|check| check == "held-cleanup"), expected, "{isolation}, {seconds} s");
        assert!(expected || found.is_empty(), "{found:?}");
    }
}

const YUGABYTE_NODE: &str = "0123456789abcdef0123456789abcdef";

/// The queries that one node of YugabyteDB ended, each as often as it says.
fn yugabyte_ended(ended: &[(TerminationReason, usize)]) -> Capture {
    let (mut source, _) = cleanup_evidence(CleanupCase::QualifiedEmptyRetention);
    source.target = DatabaseIdentity::server(engine_ids::YUGABYTE, "app", "yb.example.invalid", 5433, None).into();
    source.source = ysql_operational_source(YUGABYTE_NODE);
    source.partition = SourcePartition::Target;
    let rows: Vec<_> = ended
        .iter()
        .flat_map(|&(reason, times)| (0..times).map(move |nth| (reason, nth)))
        .map(|(reason, nth)| {
            let event = QueryTermination {
                query_id: Some("-42".into()),
                node: Some(YUGABYTE_NODE.into()),
                started_at: None,
                ended_at: format!("2020-01-01T11:59:0{nth}Z"),
                reason,
            };
            let ended = YsqlTerminationObservation::from_local_event(YUGABYTE_NODE, 16384, event).unwrap();
            let key = ended.key().unwrap();
            let body = ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::Termination(Box::new(ended))));
            TelemetryRecord::Operational(Observation::sample(YB_TERMINATED_QUERIES_SOURCE, key, body))
        })
        .collect();
    let count = u32::try_from(rows.len()).unwrap();
    let snapshot = source.observation.snapshot().unwrap().clone();
    source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        records: count,
        sources: vec![StateSourceCoverage::collected(YB_TERMINATED_QUERIES_SOURCE.into(), count)],
        ..snapshot
    });
    (source, rows)
}

#[tokio::test]
async fn a_query_that_yugabyte_ended_is_reported_with_the_rows_that_say_so() {
    use TerminationReason::{Other, Sigkill, TempFileLimit};
    let (source, rows) = yugabyte_ended(&[(TempFileLimit, 5), (Sigkill, 1)]);
    let capture = seal_operational(source, rows).await;
    let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    let said: Vec<_> = output.findings.iter().map(|row| (row.finding.id.to_string(), row.inputs.len())).collect();
    let expected = [("terminated-queries:sigkill:-42", 1), ("terminated-queries:temp-file-limit:-42", 5)];
    assert_eq!(said, expected.map(|(id, rows)| (id.to_owned(), rows)));
    assert!(output.findings.iter().all(|row| row.finding.title.contains("-42")));

    // The memory that the node had left in the same capture stands beside the kill, with a link to its row.
    let (mut source, mut rows) = yugabyte_ended(&[(TempFileLimit, 5), (Sigkill, 1)]);
    let of = |key, bytes: u64| {
        let (unit, metrics) = (CounterUnit::Bytes, YB_SERVERS_METRICS_SOURCE);
        NativeCounterSample::gauge(key, bytes, unit, MeasurementScope::Node, metrics, key)
    };
    let node = NativeCounterSet {
        ratios: vec![],
        ratio_gaps: vec![],
        identity: NativeIdentity::new(YUGABYTE_NODE).qualified("node", YUGABYTE_NODE),
        scope: MeasurementScope::Node,
        counters: vec![of("host-memory-total", 16 << 30), of("host-memory-available", 1 << 30)],
        properties: [("available".to_owned(), "true".to_owned())].into(),
    };
    rows.push(TelemetryRecord::Operational(Observation::from_counters(YB_SERVERS_METRICS_SOURCE, node).unwrap()));
    let mut snapshot = source.observation.snapshot().unwrap().clone();
    snapshot.records += 1;
    snapshot.sources.push(StateSourceCoverage::collected(YB_SERVERS_METRICS_SOURCE.into(), 1));
    source.observation = SourceObservation::plain_snapshot(snapshot);
    let capture = seal_operational(source, rows).await;
    let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    let said: Vec<_> = output.findings.iter().map(|row| (&row.finding.summary, row.inputs.len())).collect();
    let [(killed, 2), (limited, 5)] = said[..] else { panic!("{said:?}") };
    assert!(killed.contains("had 1.0 GB of its 16.0 GB of memory available"), "{killed}");
    assert!(!limited.contains("GB"), "{limited}");

    for harmless in [vec![], vec![(TempFileLimit, 4), (Other, 9)]] {
        let (coverage, found) = published(yugabyte_ended(&harmless)).await;
        assert_eq!(coverage, DerivedOutputCoverage::Evaluated);
        assert!(found.is_empty(), "{found:?}");
    }
}

/// The saved state of a SQL Server database with one sequence that has given out this number.
fn mssql_sequence(current: &str) -> Capture {
    let id = culprit_core::source_id::SEQUENCE_CAPACITY;
    let sources = vec![StateSourceCoverage::collected(id.into(), 1)];
    let sequence = SequenceCapacity {
        name: "dbo.order_no".into(),
        table: None,
        current: current.into(),
        increment: "1".into(),
        minimum: "1".into(),
        maximum: "2147483647".into(),
        cycles: false,
        allocated: true,
    };
    let row = Observation::sample(id, "dbo.order_no", ObservationBody::Sequence(sequence));
    (mssql_database_base(SnapshotDataset::Operational, sources, 1), vec![TelemetryRecord::Operational(row)])
}

#[tokio::test]
async fn a_saved_sequence_is_reported_near_its_end_without_the_tables_and_indexes() {
    let (coverage, found) = published(mssql_sequence("2147480000")).await;
    assert_eq!(coverage, DerivedOutputCoverage::Evaluated);
    assert_eq!(found, ["sequence-capacity"]);

    let (coverage, found) = published(mssql_sequence("5000")).await;
    assert_eq!(coverage, DerivedOutputCoverage::Evaluated);
    assert!(found.is_empty(), "{found:?}");
}

/// What is said about the sequence today, if it gave out this many numbers on each of the last 30 days.
async fn sequence_after_a_month(per_day: i64) -> Vec<culprit_core::Finding> {
    after_a_month(|day| mssql_sequence(&(1_300_000_000 - day * per_day).to_string())).await
}

/// What is reported today, after one capture a day. The function gets how many days ago that was.
pub(super) async fn after_a_month(capture: impl Fn(i64) -> Capture) -> Vec<culprit_core::Finding> {
    let policy = policy();
    let mut kept = EarlierPages::default();
    let mut found = Vec::new();
    for day in (0..=30).rev() {
        let (source, rows) = capture(day);
        let capture = seal_operational(source, rows).await;
        let original = capture.verified_original().unwrap();
        let (originals, display) = ([&original], display());
        let replayed = policy.replay(&originals, RECORDED_AT, &display, vec![], after(&kept));
        let (output, hours) = replayed.map(|replayed| (replayed.diagnosis, replayed.hours)).unwrap();
        let [AnalyzedHour { page, .. }] = <[AnalyzedHour; 1]>::try_from(hours).unwrap();
        kept.hours.push(HourPage { hour: page.hour.earlier(day * 24), ..page });
        found = output.findings;
    }
    // A finding leads to the saved row that it rests on.
    assert!(found.iter().all(|row| !row.inputs.is_empty()));
    found.into_iter().map(|row| row.finding).collect()
}

#[tokio::test]
async fn a_saved_sequence_is_reported_weeks_before_its_end_if_the_days_before_show_its_speed() {
    let found = sequence_after_a_month(20_000_000).await;
    let [finding] = found.as_slice() else { panic!("{}", found.len()) };
    assert_eq!(finding.id.to_string(), "sequence-capacity:dbo.order_no");
    assert_eq!(finding.title, "dbo.order_no reaches its numeric limit in about 43 days");
    assert!(sequence_after_a_month(1_000_000).await.is_empty(), "there are years left");
    // Nobody keeps the hours of a capture that somebody opens.
    let (_, found) = published(mssql_sequence("1300000000")).await;
    assert!(found.is_empty(), "{found:?}");
}

/// The saved sequences of a PostgreSQL database, with one that has given out this number.
fn postgres_sequence(current: i64) -> Capture {
    const SOURCE: &str = culprit_postgres_knowledge::catalog_scan::SEQUENCES_SOURCE;
    let (mut source, _) = cleanup_evidence(CleanupCase::QualifiedEmptyRetention);
    let snapshot = source.observation.snapshot().unwrap().clone();
    source.source = "postgres-sequences".into();
    source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Sequences,
        records: 1,
        sources: vec![StateSourceCoverage::collected(SOURCE.into(), 1)],
        ..snapshot
    });
    let identity = NativeIdentity::new("16442").qualified("database_oid", "16384");
    let current = current.to_string();
    let properties = [
        ("name", "public.order_no"),
        ("current_value", &current),
        ("step", "1"),
        ("min_value", "1"),
        ("max_value", "2147483647"),
        ("cycle", "false"),
    ];
    let catalog = NativeCatalogDefinition {
        identity: identity.clone(),
        object_type: culprit_postgres_knowledge::catalog_scan::SEQUENCE_OBJECT.into(),
        properties: properties.map(|(name, value)| (name.into(), value.into())).into(),
        definition: None,
        predicate: None,
        digests: Default::default(),
    };
    let counters = NativeCounterSet {
        identity,
        scope: MeasurementScope::Database,
        counters: vec![],
        properties: [("native_source".into(), SOURCE.into())].into(),
        ratios: vec![],
        ratio_gaps: vec![],
    };
    let key = catalog.key().unwrap();
    let body = ObservationBody::CatalogCounters(Box::new(NativeCatalogCounters { catalog, counters }));
    (source, vec![TelemetryRecord::Operational(Observation::sample(SOURCE, key, body))])
}

/// PostgreSQL's sequences have a capture of their own, which is read like a catalog. The days before count there too.
#[tokio::test]
async fn a_capture_that_has_only_sequences_is_compared_with_the_days_before_too() {
    let month = async |per_day| after_a_month(|day| postgres_sequence(1_300_000_000 - day * per_day)).await;
    let found = month(20_000_000).await;
    let [finding] = found.as_slice() else { panic!("{}", found.len()) };
    assert_eq!(finding.title, "public.order_no reaches its numeric limit in about 43 days");
    assert!(month(1_000_000).await.is_empty(), "there are years left");
}

#[tokio::test]
async fn an_ordinary_month_with_a_bulk_load_says_nothing_about_a_sequence() {
    // Nobody works on weekends. The load took a third of the numbers that were left, and nothing goes on at that speed.
    let on_day = |ago: i64| match ago {
        4 => 300_000_000,
        _ if ago % 7 < 2 => 0,
        _ => 1_000_000,
    };
    let now = 1_300_000_000;
    let given_out = |day: i64| now - (0..day).map(on_day).sum::<i64>();
    let found = after_a_month(|day| mssql_sequence(&given_out(day).to_string())).await;
    assert!(found.is_empty(), "{found:?}");
}

/// A link to a copy in another region that is this many seconds late.
fn geo_link(lag: u64) -> Capture {
    let (source, mut rows) = replication_evidence(ReplicationCase::MssqlGeoLink);
    let [TelemetryRecord::Replication(row)] = rows.as_mut_slice() else { panic!("one link") };
    let ReplicationFact::Engine(EngineFact::Mssql(MssqlFact::GeoLink(link))) = &mut row.fact else { panic!("a link") };
    link.lag_seconds = Some(Counter::new(lag));
    (source, rows)
}

/// What this check says about a capture at 12:00, after one ten minutes earlier: the titles of its findings, and its
/// state with the reason, which is empty when there is none.
async fn judged_after(check: &str, before: Option<Capture>, now: Capture) -> (Vec<String>, CheckStatus, String) {
    let before = match before {
        Some(before) => {
            let (source, rows) = read_at(before, "11:50");
            Some(seal_between(source, rows, "2020-01-01T11:50:00Z", "2020-01-01T11:50:01Z").await)
        }
        None => None,
    };
    let (source, rows) = read_at(now, "12:00");
    let now = seal_operational(source, rows).await;
    let output =
        policy().synthesize_captures(&now, &before.iter().collect::<Vec<_>>(), RECORDED_AT, &display()).unwrap();
    output.validate().unwrap();
    let state = output.description.finding_evaluations.checks.iter().find(|state| state.check == check).unwrap();
    let found: Vec<_> = output.findings.iter().filter(|row| row.finding.check == check).collect();
    // A finding leads to the saved row that it rests on.
    assert!(found.iter().all(|row| !row.inputs.is_empty()));
    let titles = found.iter().map(|row| row.finding.title.clone()).collect();
    (titles, state.status, state.reason.clone().unwrap_or_default())
}

/// What a readable copy in Azure SQL Database says about itself.
fn azure_copy(lag: u64) -> Capture {
    let (source, mut rows) = replication_evidence(ReplicationCase::MssqlAzureLocalState);
    for row in &mut rows {
        let TelemetryRecord::Replication(row) = row else { panic!("a copy") };
        let ReplicationFact::Engine(EngineFact::Mssql(MssqlFact::AzureReplicaState(copy))) = &mut row.fact else {
            panic!("a copy")
        };
        copy.progress.is_primary = Some(false);
        copy.progress.secondary_lag_seconds = Some(Counter::new(lag));
        copy.progress.redo_queue_kb = None;
    }
    (source, rows)
}

#[tokio::test]
async fn a_saved_late_copy_is_reported_only_when_the_capture_before_shows_it_too() {
    let judged = async |before, now| {
        let (found, status, reason) = judged_after("replica-lag", before, now).await;
        (found.len(), status, reason)
    };
    let without_a_finding = |reason: String| (0, CheckStatus::InsufficientEvidence, reason);
    let unconfirmed = without_a_finding(t!("check.replica_lag.unconfirmed"));
    // The rows of the copies that were seen never prove that all are fine.
    let nothing_to_say = without_a_finding(t!("evidence.incomplete_coverage"));

    let cases: [fn() -> Capture; 4] = [
        || replication_evidence(ReplicationCase::PostgresSlots),
        || replication_evidence(ReplicationCase::MySqlChannel),
        || geo_link(7200),
        || azure_copy(7200),
    ];
    for (case, late) in cases.into_iter().enumerate() {
        assert_eq!(judged(None, late()).await, unconfirmed, "case {case}");
        let (found, status, _) = judged(Some(late()), late()).await;
        assert_eq!((found > 0, status), (true, CheckStatus::Findings), "case {case}");
    }

    assert_eq!(judged(Some(geo_link(0)), geo_link(7200)).await, unconfirmed);
    // Late before and in time now: there is nothing to confirm.
    assert_eq!(judged(Some(geo_link(7200)), geo_link(0)).await, nothing_to_say);
    assert_eq!(judged(None, geo_link(0)).await, nothing_to_say);
}

#[tokio::test]
async fn a_saved_cache_entry_is_reported_when_it_reserves_far_more_memory_than_it_uses() {
    use crate::capture_fixtures::statement_grants::{StatementGrantCase, statement_grant_evidence};
    let judged = async |runs, granted, used| {
        let (source, mut rows) = statement_grant_evidence(StatementGrantCase::Complete);
        for row in &mut rows {
            let TelemetryRecord::Operational(row) = row else { panic!("a cache entry") };
            let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlStatementGrants(row))) = &mut row.body else {
                panic!("a cache entry")
            };
            let count = |value: u64| Some(Counter::new(value));
            (row.executions, row.total_grant_kibibytes, row.total_used_kibibytes) =
                (count(runs), count(granted), count(used));
        }
        let capture = seal_operational(source, rows).await;
        let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
        output.validate().unwrap();
        assert_eq!(output.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
        // Each finding leads to the row of its own entry.
        assert!(output.findings.iter().all(|row| row.finding.check == "memory-grant" && row.inputs.len() == 1));
        output.findings.len()
    };
    let megabytes = |count: u64| count * 1024;
    assert_eq!(judged(5, megabytes(250), megabytes(62)).await, 2);
    assert_eq!(judged(4, megabytes(200), megabytes(1)).await, 0, "too few runs");
    assert_eq!(judged(5, megabytes(249), megabytes(1)).await, 0, "less than 50 MB a run");
    assert_eq!(judged(5, megabytes(250), megabytes(63)).await, 0, "more than a quarter used");
}

/// The saved checkpoints of a PostgreSQL server, of this version and in these numbers, counted since `reset`.
fn postgres_checkpoints(version: u32, timed: u64, requested: u64, reset: Option<&str>) -> Capture {
    let (id, mut values) = if version >= 170_000 {
        ("pg_stat_checkpointer", serde_json::json!({ "num_timed": timed, "num_requested": requested }))
    } else {
        ("pg_stat_bgwriter", serde_json::json!({ "checkpoints_timed": timed, "checkpoints_req": requested }))
    };
    values["stats_reset"] = reset.into();
    postgres_server(version, id, values)
}

/// The saved state of a PostgreSQL server, with one row of this source.
pub(super) fn postgres_server(version: u32, id: &'static str, values: serde_json::Value) -> Capture {
    let (mut source, _) = cleanup_evidence(CleanupCase::QualifiedEmptyRetention);
    let instance = culprit_postgres_knowledge::instance::endpoint("10.0.0.5", "5432", "7").unwrap();
    source.partition =
        SourcePartition::InstanceLocal { member: Some(instance.clone()), epoch: Some("fixture-start".into()) };
    source.target = CollectionTarget::Shared(instance);
    let snapshot = source.observation.snapshot().unwrap().clone();
    source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        records: 1,
        sources: vec![StateSourceCoverage::collected(id.into(), 1)],
        ..snapshot
    });
    let context = culprit_postgres_knowledge::operational::CounterReadContext {
        database_oid: "5",
        started_at: "2019-12-01T00:00:00Z",
        block_bytes: 8192,
        version,
    };
    let counters = culprit_postgres_knowledge::operational::decode_values(id, values, context).unwrap();
    (source, vec![TelemetryRecord::Operational(Observation::from_counters(id, counters).unwrap())])
}

#[tokio::test]
async fn a_postgres_server_is_judged_once_and_by_name() {
    for version in [160_000, 170_000] {
        let judged = async |timed, requested, reset| {
            let (source, records) = postgres_checkpoints(version, timed, requested, reset);
            let capture = seal_operational(source, records).await;
            let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
            output.validate().unwrap();
            assert_eq!(output.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
            // The checks of one database aren't named, neither as done nor as missing.
            let [state] = output.description.finding_evaluations.checks.as_slice() else { panic!("one check") };
            assert_eq!(state.check, "checkpoint-pressure");
            (output.findings, state.status)
        };
        // The counters say since when they count. An hour of them is an answer.
        for (reset, expected) in [
            (Some("2020-01-01T02:00:00Z"), CheckStatus::Assessed),
            (Some("2020-01-01T11:30:00Z"), CheckStatus::InsufficientEvidence),
            (None, CheckStatus::InsufficientEvidence),
        ] {
            let (found, status) = judged(90, 10, reset).await;
            assert_eq!((found.len(), status), (0, expected), "{version} {reset:?}");
        }

        let (found, status) = judged(50, 50, None).await;
        assert_eq!(status, CheckStatus::Findings);
        let [row] = found.as_slice() else { panic!("{version}: {}", found.len()) };
        assert_eq!(row.finding.check, "checkpoint-pressure");
        let server = culprit_postgres_knowledge::instance::endpoint("10.0.0.5", "5432", "7").unwrap();
        assert_eq!(row.database, Some(IncidentDatabaseSelector::of_shared(&server).unwrap()));
        let summary = &row.finding.summary;
        assert!(summary.ends_with("This concerns every database on the server 10.0.0.5."), "{summary}");
    }
}

#[tokio::test]
async fn a_saved_deadlock_counter_is_reported_with_its_own_row() {
    let judged = async |deadlocks: Option<u64>| {
        let (source, mut rows) =
            crate::capture_fixtures::connection_outcomes::connection_outcome_evidence_cases().remove(0);
        let TelemetryRecord::Operational(row) = &mut rows[0] else { panic!("the counters of a database") };
        let ObservationBody::CounterSet(set) = &mut row.body else { panic!("the counters of a database") };
        let commits = set.counters[0].clone();
        set.counters.extend(deadlocks.map(|count| NativeCounterSample {
            key: "deadlocks".into(),
            native_name: "deadlocks".into(),
            value: MeasurementValue::count(count),
            ..commits
        }));
        let capture = seal_operational(source, rows).await;
        let output = policy().synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
        output.validate().unwrap();
        let state = output.description.finding_evaluations.checks.iter().find(|state| state.check == "deadlocks");
        let status = state.expect("the check is asked").status;
        let found: Vec<_> = output.findings.into_iter().filter(|row| row.finding.check == "deadlocks").collect();
        (found, status)
    };
    // A counter that can be reset is no proof that nothing happened, and one that is missing even less.
    for count in [Some(0), None] {
        let (found, status) = judged(count).await;
        assert_eq!((found.len(), status), (0, CheckStatus::InsufficientEvidence), "{count:?}");
    }

    let (found, _) = judged(Some(3)).await;
    let [row] = found.as_slice() else { panic!("{}", found.len()) };
    assert_eq!(row.finding.id.as_str(), "deadlocks:counter");
    assert_eq!(row.inputs.len(), 1);
    assert!(row.finding.summary.contains("The counter names no statement."), "{}", row.finding.summary);
}

/// A node whose counters began again.
fn restarted(case: crate::capture_fixtures::galera::GaleraCase) -> Capture {
    let (source, mut rows) = crate::capture_fixtures::galera::galera_evidence(case);
    for row in &mut rows {
        let TelemetryRecord::Operational(row) = row else { panic!("a node") };
        let ObservationBody::Engine(EngineFact::Mysql(MysqlFact::MariadbGalera(point))) = &mut row.body else {
            panic!("a node")
        };
        point.paused_nanoseconds = Some(Counter::new(0));
    }
    (source, rows)
}

#[tokio::test]
async fn a_cluster_is_reported_only_when_two_captures_in_a_row_show_the_same_trouble() {
    use crate::capture_fixtures::{
        galera::{GaleraCase, galera_evidence},
        group_replication::{GroupReplicationCase, group_members_evidence, group_replication_evidence},
    };
    let judged = async |before, now| judged_after("cluster-health", before, now).await;
    let unconfirmed = (vec![], CheckStatus::InsufficientEvidence, t!("check.cluster_health.unconfirmed"));
    let healthy = (vec![], CheckStatus::Assessed, String::new());

    let node = galera_evidence;
    // One look at a node that can't serve says nothing else about it, so there is nothing to judge.
    let unknown = (vec![], CheckStatus::Unavailable, t!("check.cluster_health.unconfirmed"));
    assert_eq!(judged(None, node(GaleraCase::Disconnected)).await, unknown);
    assert_eq!(judged(Some(node(GaleraCase::Queued)), node(GaleraCase::Disconnected)).await, unknown);
    assert_eq!(judged(Some(node(GaleraCase::Disconnected)), node(GaleraCase::Queued)).await, healthy);
    let (found, status, _) = judged(Some(node(GaleraCase::Disconnected)), node(GaleraCase::NonPrimary)).await;
    assert_eq!((found.len(), status), (1, CheckStatus::Findings));
    // The node started again between the captures. Nobody can say how long its writes paused, but it still can't serve.
    let (found, status, _) = judged(Some(node(GaleraCase::Disconnected)), restarted(GaleraCase::NonPrimary)).await;
    assert_eq!((found.len(), status), (1, CheckStatus::Findings));
    // Nothing is missing on a server without a cluster.
    let (found, status, _) = judged(None, node(GaleraCase::Disabled)).await;
    assert_eq!((found.len(), status), (0, CheckStatus::NotApplicable));

    let group = group_replication_evidence;
    let online = |ids: &[&str]| group_members_evidence(&ids.iter().map(|id| (*id, "ONLINE")).collect::<Vec<_>>());
    let three = || online(&["a", "b", "c"]);
    assert_eq!(judged(None, group(GroupReplicationCase::MemberError)).await, unconfirmed);
    assert_eq!(judged(Some(three()), group(GroupReplicationCase::MemberError)).await, unconfirmed);
    assert_eq!(judged(Some(group(GroupReplicationCase::MemberError)), three()).await, healthy);
    assert_eq!(judged(None, three()).await, healthy);
    // The group took a member out, and no list has it any more. What stays is that it can't lose another one.
    let two = || online(&["a", "b"]);
    assert_eq!(judged(Some(three()), two()).await, unconfirmed, "it may be back after a restart");
    let (found, status, _) = judged(Some(two()), two()).await;
    assert_eq!(
        (found.as_slice(), status),
        (&["The replication group has only 2 members".to_owned()][..], CheckStatus::Findings)
    );
    let (found, ..) = judged(Some(two()), online(&["a"])).await;
    assert_eq!(found, ["The replication group has only one member"]);
    // A server without a group lists nobody, or only itself and that it doesn't take part.
    for alone in [group(GroupReplicationCase::Disabled), group(GroupReplicationCase::Empty)] {
        assert!(judged(Some(alone.clone()), alone).await.0.is_empty());
    }
    let lasting = async |case| judged(Some(group(case)), group(case)).await.0;
    assert_eq!(lasting(GroupReplicationCase::Unreachable).await, ["One member of the replication group isn't online"]);
    assert_eq!(lasting(GroupReplicationCase::Recovering).await, ["One member is still joining the replication group"]);
}

const SAMPLES_IN_TEN_MINUTES: i64 = 40;

/// The resource history of ten minutes, this many of them after six o'clock, with a processor that was this busy.
fn resource_history(target: &CollectionTarget, minutes: i64, busy: f64) -> Capture {
    let (mut source, mut rows) = resource_io_evidence(DataIoAccounting::Unknown);
    let start = parse_epoch("2020-01-01T06:00:00Z") + minutes * 60;
    let at = |second: i64| culprit_model::format::iso_from_epoch((start + second) as f64);
    source.target = target.clone();
    source.observation = SourceObservation::retained_samples(SampleHistoryDescription {
        from: at(0),
        until: at(601),
        observed_at: at(700),
        available_from: Some(at(-3_600)),
        available_until: Some(at(690)),
        expected_samples: SAMPLES_IN_TEN_MINUTES as u32,
        nominal_period_ms: Some(15_000),
    });
    let Some(TelemetryRecord::ResourceSample(ResourceSampleRecord::Portable(sample))) = rows.pop() else {
        panic!("a sample")
    };
    let rows = (1..=SAMPLES_IN_TEN_MINUTES).map(|position| {
        let mut sample = sample.clone();
        sample.at = at(position * 15);
        let metric = &mut sample.metrics[0];
        (metric.key, metric.value) = ("cpu".into(), Some(busy));
        if target.shared().is_some() {
            (metric.scope, metric.limit_basis) = (MeasurementScope::Pool, ResourceLimitBasis::PoolLimit);
            sample.replica_id = None;
        }
        TelemetryRecord::from(sample)
    });
    (source, rows.collect())
}

fn parse_epoch(at: &str) -> i64 {
    culprit_model::format::epoch_seconds(at).unwrap() as i64
}

/// What the limit check says about the last of these captures, each one ten minutes after the one before it. The
/// collector keeps the hours between them.
async fn limits_after(target: &CollectionTarget, busy: &[f64]) -> (Vec<culprit_core::Finding>, CheckStatus) {
    let policy = policy();
    let mut kept = EarlierPages::default();
    let mut last = None;
    for (minutes, &busy) in (0..).step_by(10).zip(busy) {
        let (source, rows) = resource_history(target, minutes, busy);
        let capture = seal_operational(source, rows).await;
        let original = capture.verified_original().unwrap();
        let (originals, display) = ([&original], display());
        let replayed = policy.replay(&originals, RECORDED_AT, &display, vec![], after(&kept)).unwrap();
        last = Some(replayed.diagnosis);
        let pages = replayed.hours.into_iter().map(|hour| hour.page).collect::<Vec<_>>();
        for page in pages {
            match kept.hours.iter_mut().find(|known| known.hour == page.hour) {
                Some(known) => assert_eq!(culprit_checks::ledger::take(known, page), Taken::Added),
                None => kept.hours.push(page),
            }
        }
    }
    let output = last.unwrap();
    output.validate().unwrap();
    assert_eq!(output.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
    // A finding leads to the samples of this capture, also when only the earlier ones reached the limit.
    assert!(output.findings.iter().all(|row| row.finding.check == "tier-limit" && !row.inputs.is_empty()));
    let state = output.description.finding_evaluations.checks.iter().find(|state| state.check == "tier-limit");
    (output.findings.iter().map(|row| row.finding.clone()).collect(), state.unwrap().status)
}

#[tokio::test]
async fn a_limit_is_judged_over_the_saved_hours_and_not_by_one_capture() {
    let database: CollectionTarget =
        DatabaseIdentity::server(engine_ids::MSSQL, "shop", "sql.example.invalid", 1433, None).into();
    let judged = async |busy: &[f64]| {
        let (found, status) = limits_after(&database, busy).await;
        (found.len(), status)
    };
    // Ten and twenty minutes at the limit don't say how often that happens.
    assert_eq!(judged(&[99.0]).await, (0, CheckStatus::InsufficientEvidence));
    assert_eq!(judged(&[99.0, 99.0]).await, (0, CheckStatus::InsufficientEvidence));
    assert_eq!(judged(&[99.0, 99.0, 99.0]).await, (1, CheckStatus::Findings));
    assert_eq!(judged(&[94.0, 94.0, 94.0]).await, (0, CheckStatus::Assessed));

    let (found, _) = limits_after(&database, &[99.0, 40.0, 40.0, 40.0]).await;
    let [finding] = found.as_slice() else { panic!("a quarter of the time: {}", found.len()) };
    assert_eq!((finding.id.to_string(), finding.severity), ("tier-limit:cpu".into(), culprit_model::Severity::Medium));
    // Less than a tenth of the time.
    let mut calm = vec![40.0; 11];
    calm[0] = 99.0;
    assert_eq!(judged(&calm).await, (0, CheckStatus::Assessed));
}

#[tokio::test]
async fn a_pool_at_its_limit_is_reported_once_and_by_name() {
    let pool = CollectionTarget::Shared(server(engine_ids::MSSQL, SharedResourceKind::Pool));
    let (found, status) = limits_after(&pool, &[99.0, 99.0, 99.0]).await;
    assert_eq!(status, CheckStatus::Findings);
    let [finding] = found.as_slice() else { panic!("{}", found.len()) };
    assert!(finding.summary.ends_with("This concerns every database in the pool db-host-1."), "{}", finding.summary);
    assert!(limits_after(&pool, &[50.0, 50.0, 50.0]).await.0.is_empty());
}
