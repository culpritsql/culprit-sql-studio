//! Which samples, scopes and selections are taken for what they say they are.
use super::{MssqlFact, snapshot};
use crate::{
    activity::MssqlActivityPoint,
    dataset::MssqlDataset,
    operations::queues::QueueKind,
    reads::RowsOfReads,
    request_work::memory::ExecutionGrantState,
    test_support::{page_waits, request_memory},
};
use culprit_model::{MeasurementScope, StateSourceCoverage, plan::DefinitionPayload};
use culprit_mssql_portable::PROFILE;
use culprit_protocol::redact::FactShareDisposition;
use culprit_protocol::{
    DatasetFields, DefinitionFields, ObservedSample, ObservedSourceId, SamplePayload, StateSnapshotDescription,
};

mod rows;
mod scopes;
mod selections;

type Fact = MssqlFact<MssqlActivityPoint, (), ()>;
type Header = StateSnapshotDescription<DatasetFields<MssqlDataset>>;

/// A read of one source between these times, whose rows may not be all there are.
fn header(
    dataset: DatasetFields<MssqlDataset>,
    (from, until): (&str, &str),
    source: impl Into<String>,
    records: u32,
) -> Header {
    StateSnapshotDescription {
        dataset,
        observed_from: from.into(),
        observed_until: until.into(),
        records,
        sources: vec![StateSourceCoverage::observed(source.into(), records, false)],
    }
}

#[test]
fn a_sample_is_taken_only_whole_and_from_its_own_read() {
    for rows::Row { source, fact, damaged } in rows::all() {
        let own = source.unwrap_or("the read that checks it");
        assert!(fact.valid_sample_from(own), "{own}: {fact:?}");
        assert!(!damaged.valid_sample_from(own), "{own}: {damaged:?}");
        assert_eq!(fact.valid_sample_from("another read"), source.is_none(), "{own}");
    }
    assert!(!Fact::ReadableSecondaryRecoveryScope.valid_sample_from("another read"), "a scope is no sample");
}

/// Whoever could save them as a sample would have the same row twice, once under each kind.
#[test]
fn a_definition_and_what_a_database_says_of_its_tuning_are_no_samples() {
    use crate::plan_cache::reads::cached_definitions::{Limits, fixture};
    let limits = Limits::from_budget(&culprit_protocol::CollectionBudget::default()).unwrap();
    let definition = Fact::MssqlCachedDefinition(Box::new(fixture::decode(&fixture::row(), &limits, None).unwrap()));
    assert!(definition.is_valid_definition() && definition.definition_key().is_ok());
    let option = crate::workload_advice::AutomaticTuningOption {
        name: "FORCE_LAST_GOOD_PLAN".into(),
        desired: "ON".into(),
        actual: "ON".into(),
        reason: None,
    };
    let tuning = Fact::MssqlTuningAutomaticOption(Box::new(option));
    assert!(tuning.tuning_evidence().is_some() && !tuning.is_valid_definition());
    for fact in [definition, tuning] {
        for own in fact.read_sources().unwrap() {
            assert!(!fact.valid_sample_from(own), "{own}");
        }
        assert!(fact.sample_key().is_err());
    }
}

#[test]
fn a_sample_is_kept_under_its_own_key() {
    for rows::Row { fact, .. } in rows::all() {
        let key = fact.sample_key().unwrap();
        assert!(fact.matches_sample_key(&key) && !fact.matches_sample_key("another key"), "{key}");
    }
    assert!(Fact::ReadableSecondaryRecoveryScope.sample_key().is_err());
    assert!(!Fact::ReadableSecondaryRecoveryScope.matches_sample_key(""));
    for (kind, key) in [
        (QueueKind::MemoryGrants, "memory-grants"),
        (QueueKind::WorkerTasks, "worker-tasks"),
        (QueueKind::CompilationRequests, "compilation-requests"),
    ] {
        assert_eq!(Fact::Queue(rows::queue(kind)).sample_key().unwrap(), key);
    }
}

/// The version store is a single row, so the envelope around it chooses the key.
#[test]
fn the_single_row_of_the_version_store_fits_any_key() {
    let row = serde_json::json!({
        "available_columns": ["persistent_version_store_size_kb"], "off_row_cleanup": {}, "aborted_cleanup": {}
    });
    let mut store: crate::operations::persistent_versions::MssqlPersistentVersionStore =
        serde_json::from_value(row).unwrap();
    let fact = Fact::MssqlPersistentVersionStore(Box::new(store.clone()));
    assert!(fact.valid_sample_from("version store") && fact.matches_sample_key("any"));
    store.available_columns.clear();
    assert!(!Fact::MssqlPersistentVersionStore(Box::new(store)).valid_sample_from("version store"));
}

/// A read names its row of space itself: a filegroup, the log, or tempdb.
#[test]
fn a_row_of_space_fits_any_key_and_only_the_read_of_its_population() {
    use crate::pressure_checks::allocation::{FILE_CAPACITY_SOURCE, LOG_CAPACITY_SOURCE};
    let mut space = rows::space();
    let fact = Fact::MssqlOperationalSpace(Box::new(space.clone()));
    assert!(fact.is_named_by_its_read() && fact.matches_sample_key("filegroup:1"));
    assert!(fact.valid_sample_from(FILE_CAPACITY_SOURCE) && !fact.valid_sample_from(LOG_CAPACITY_SOURCE));
    assert_eq!(fact.sample_scope(), MeasurementScope::Database);
    assert!(matches!(fact.snapshot_disposition(), FactShareDisposition::OutsideSnapshot));
    space.observed_at.clear();
    assert!(!Fact::MssqlOperationalSpace(Box::new(space)).valid_sample_from(FILE_CAPACITY_SOURCE), "read at no time");
}

/// Everything else has one key, which its values give.
#[test]
fn a_sample_with_its_own_key_is_not_named_by_its_read() {
    for rows::Row { fact, .. } in rows::all() {
        assert!(!fact.is_named_by_its_read(), "{fact:?}");
    }
}

#[test]
fn only_what_all_databases_share_is_measured_for_the_server() {
    for rows::Row { fact, .. } in rows::all() {
        let server = matches!(fact, Fact::MssqlInstanceResources(_) | Fact::TaskSpace(_));
        let expected = if server { MeasurementScope::Server } else { MeasurementScope::Database };
        assert_eq!(fact.sample_scope(), expected, "{fact:?}");
    }
}

/// A sample belongs inside the read that interprets it. Alone in a shared report it would claim more than it knows.
#[test]
fn a_shared_report_holds_no_loose_samples() {
    for rows::Row { fact, .. } in rows::all() {
        assert!(matches!(fact.snapshot_disposition(), FactShareDisposition::OutsideSnapshot), "{fact:?}");
    }
    let read = Fact::PageWaits(Box::new(page_waits::snapshot()));
    assert!(matches!(read.snapshot_disposition(), FactShareDisposition::Keep), "its statements can be masked");
}

#[test]
fn a_masked_sample_shows_no_value_of_its_statement() {
    const READ: &str = "SELECT payload FROM dbo.orders WHERE customer_id=9264";
    const WRITE: &str = "INSERT INTO dbo.orders VALUES (1)";
    let raw = |payload: &mut DefinitionPayload, text: &str| {
        *payload = DefinitionPayload::sql_with_grammar(text, PROFILE.grammar());
        crate::test_support::restore_raw_statement(payload, text);
    };
    let mut grant = request_memory::observation::<MssqlActivityPoint>("61", ExecutionGrantState::Granted);
    request_memory::associated(&mut grant);
    let mut task = rows::task();
    task.request = grant.request.clone();
    raw(&mut grant.request.as_mut().unwrap().statement, READ);
    raw(&mut task.request.as_mut().unwrap().statement, READ);
    let mut page = page_waits::observation();
    raw(&mut page.request.statement, READ);
    let (_, _, mut writers) = page_waits::writer();
    raw(&mut writers.candidates[0].request.as_mut().unwrap().statement, WRITE);
    let (_, _, mut holders) = page_waits::holder();
    raw(&mut holders.before.holder.request.as_mut().unwrap().statement, WRITE);
    let mut grants = rows::grants();
    raw(&mut grants.statement, READ);
    let mut compilation = rows::compilation();
    raw(&mut compilation.statement, READ);
    for mut fact in [
        Fact::ExecutionGrant(Box::new(grant)),
        Fact::TaskSpace(Box::new(task)),
        Fact::PageWait(Box::new(page)),
        Fact::PageWaitWriters(Box::new(writers)),
        Fact::PageTaskHolders(Box::new(holders)),
        Fact::MssqlStatementGrants(Box::new(grants)),
        Fact::MssqlQueryCompilation(Box::new(compilation)),
    ] {
        let shown = |fact: &Fact| {
            let text = serde_json::to_string(fact).unwrap();
            text.contains("customer_id=9264") || text.contains("VALUES (1)")
        };
        assert!(shown(&fact), "{fact:?}");
        fact.redact_sample(PROFILE.grammar());
        assert!(!shown(&fact), "{fact:?}");
    }
}

/// Statements and plans are stored apart from the row that carries them, and found again by their path.
#[test]
fn every_statement_of_a_sample_is_found_by_its_path() {
    use culprit_protocol::DefinitionContentKind::{Plan, Sql};
    let paths = |fact: Fact| {
        let mut fields = DefinitionFields::new("row");
        fact.record_definitions(&mut fields);
        let found = fields.into_references().into_iter().map(|field| (field.kind, field.pointer.into_owned()));
        found.collect::<Vec<_>>()
    };
    let sql = |path: &str| (Sql, format!("row/{path}"));
    let mut grant = request_memory::observation("61", ExecutionGrantState::Granted);
    request_memory::associated(&mut grant);
    let mut task = rows::task();
    assert_eq!(paths(Fact::TaskSpace(Box::new(task.clone()))), [], "no request was seen for the task");
    task.request = grant.request.clone();
    assert_eq!(paths(Fact::TaskSpace(Box::new(task))), [sql("request/statement")]);
    assert_eq!(paths(Fact::ExecutionGrant(Box::new(grant))), [sql("request/statement")]);
    assert_eq!(paths(Fact::PageWait(Box::new(page_waits::observation()))), [sql("request/statement")]);
    let writers =
        [sql("page/request/statement"), (Plan, "row/candidates/0/plan".into()), sql("candidates/0/request/statement")];
    assert_eq!(paths(Fact::PageWaitWriters(Box::new(page_waits::writer().2))), writers);
    let holders = ["page/request/statement", "before/holder/request/statement", "after/holder/request/statement"];
    assert_eq!(paths(Fact::PageTaskHolders(Box::new(page_waits::holder().2))), holders.map(sql));
    assert_eq!(paths(Fact::MssqlStatementGrants(Box::new(rows::grants()))), [sql("statement")]);
    assert_eq!(paths(Fact::MssqlQueryCompilation(Box::new(rows::compilation()))), [sql("statement")]);
    assert_eq!(paths(Fact::Queue(rows::queue(QueueKind::WorkerTasks))), []);
}

#[test]
fn change_capture_is_read_from_both_of_its_sources() {
    use crate::operations::change_capture::ChangeCapturePoint;
    let points = rows::all().into_iter().filter_map(|row| match row.fact.change_capture_point() {
        Some(ChangeCapturePoint::Cdc(_)) => Some("cdc"),
        Some(ChangeCapturePoint::ChangeFeed(_)) => Some("change feed"),
        None => None,
    });
    assert_eq!(points.collect::<Vec<_>>(), ["cdc", "change feed"]);
}

#[test]
fn failed_memory_requests_are_taken_only_for_the_server_or_pool_that_hosts_them() {
    use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
    let fact = Fact::MssqlOutOfMemory(Box::new(crate::test_support::memory_failures::observation()));
    let shared = |kind| {
        culprit_protocol::CollectionTarget::Shared(SharedResourceIdentity {
            engine: crate::ID,
            kind,
            namespace: NativeIdentity::new("namespace"),
            native: NativeIdentity::new("resource"),
        })
    };
    let taken = |source: &str, target: &_| {
        let source = ObservedSourceId::new(source);
        let sample = ObservedSample::plain(&source, "1", MeasurementScope::Server);
        fact.matches_native_measurement(MssqlDataset::MemoryFailures, target, &sample)
    };
    let own = crate::read_sources::resources::MEMORY_FAILURES.id;
    assert!(taken(own, &shared(SharedResourceKind::Instance)));
    assert!(taken(own, &shared(SharedResourceKind::Pool)));
    assert!(!taken("another read", &shared(SharedResourceKind::Instance)));
    assert!(!taken(own, &shared(SharedResourceKind::Node)));
    let database = DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None).into();
    assert!(!taken(own, &database), "the database only served as the way in");
}

struct Saved {
    source: ObservedSourceId,
    key: &'static str,
    valid: bool,
}

impl snapshot::SnapshotSample for Saved {
    type NativeFact = Fact;
    fn native_fact(&self) -> Option<&Fact> {
        None
    }
    fn sample_identity(&self) -> ObservedSample<'_> {
        ObservedSample::plain(&self.source, self.key, MeasurementScope::Database)
    }
    fn is_valid(&self) -> bool {
        self.valid
    }
}

#[test]
fn a_saved_read_holds_each_of_its_own_rows_once() {
    let row = |source: &str, key, valid| Saved { source: source.into(), key, valid };
    let accepted = |rows: &[Saved]| snapshot::original_rows("task space", rows, |row| row.key != "refused");
    assert!(accepted(&[]));
    assert!(accepted(&[row("task space", "1", true), row("task space", "2", true)]));
    assert!(!accepted(&[row("task space", "1", true), row("task space", "1", true)]), "the same row twice");
    assert!(!accepted(&[row("task space", "1", true), row("page waits", "2", true)]), "a row of another read");
    assert!(!accepted(&[row("task space", "1", true), row("task space", "2", false)]), "a damaged row");
    assert!(!accepted(&[row("task space", "1", true), row("task space", "refused", true)]));
    let unnamed: [Saved; 0] = [];
    assert!(!snapshot::original_rows("", &unnamed, |_| true));
}

#[test]
fn the_change_captures_of_a_scan_need_one_saved_read() {
    assert!(snapshot::change_capture_has_originals(1, 0) && snapshot::change_capture_has_originals(0, 1));
    assert!(!snapshot::change_capture_has_originals(0, 0));
}
