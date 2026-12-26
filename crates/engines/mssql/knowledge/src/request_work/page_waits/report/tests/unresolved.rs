//! A page that could not be read still names the request that waits for it.
use crate::{
    activity::MssqlActivityPoint,
    request_work::page_waits::{
        PageReadOnce, PageWaitAddress, PageWaitObject, PageWaitObservation, PageWaitRecheck, PageWaitRelation,
        PageWaitRequestState, PageWaitResolution,
        report::{explain_observations, unresolved_message},
    },
};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeActivityIdentity, NativeIdentity, SourceId, SourceOutcome, SourceState,
    plan::{ActivityClient, DefinitionPayload},
    t,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_mssql_portable::PROFILE;
use culprit_protocol::{
    ActivityWaitOwner, UnknownWaitOwner,
    activity::{ActivityBlockingStatus, ActivityCounters, ActivityWait},
};

#[test]
fn unresolved_scope_permissions_and_reuse_preserve_original_waiter_without_a_current_target() {
    let resource = ObservedWaitResource {
        kind: WaitResourceKind::MemoryPage,
        native: NativeIdentity::new("7:1:4144").qualified("source", "native-request-wait-resource"),
    };
    let statement =
        DefinitionPayload::sql_with_grammar("SELECT payload FROM app.orders WHERE customer=9264", PROFILE.grammar());
    let request = MssqlActivityPoint {
        blocking_status: ActivityBlockingStatus::Known,
        last_request_age_ms: None,
        transaction_age_ms: None,
        open_transactions: Some(0),
        session_counters: ActivityCounters::default(),
        request_counters: Some(ActivityCounters::default()),
        session_context: None,
        key: ActivityKey {
            session: NativeActivityIdentity { id: "61".into(), generation: "native-login-1".into() },
            request: Some(NativeActivityIdentity { id: "0".into(), generation: "native-request-1".into() }),
            transaction: None,
        },
        idle: false,
        scope: ActivityScopeBasis::RequestDatabase,
        state: "suspended".into(),
        database: Some("shop".into()),
        command: None,
        elapsed_ms: None,
        waiting_on_lock: None,
        wait: Some(ActivityWait {
            class: None,
            identified_resources: vec![resource.clone()],
            native_type: Some("PAGELATCH_EX".into()),
            elapsed_ms: Some(culprit_model::Counter::new(1)),
            owners: vec![ActivityWaitOwner::Unknown {
                native_id: "-5".into(),
                reason: UnknownWaitOwner::UntrackedLatch,
            }],
            resources: None,
        }),
        query_hash: None,
        statement_identity: None,
        code: None,
        client: Some(ActivityClient { application: Some("private-app-label".into()), user: None, host: None }),
        statement,
        previous: None,
        statement_maintenance: None,
    };
    let source = SourceOutcome {
        source: SourceId::parse("native page observations").expect("a valid source identifier"),
        state: SourceState::Partial,
        reason: None,
    };
    for resolution in [
        PageWaitResolution::OutsideDatabase,
        PageWaitResolution::Unsupported,
        PageWaitResolution::PermissionDenied,
        PageWaitResolution::Unavailable,
        PageWaitResolution::ChangedMetadata,
        PageWaitResolution::UnverifiedSource,
        PageWaitResolution::UnrecognizedAddress,
        PageWaitResolution::Limit,
    ] {
        let row = PageWaitObservation {
            task_wait: None,
            source: "native page observations".into(),
            observed_from: "2026-11-13T10:00:00.1Z".into(),
            observed_until: "2026-11-13T10:00:00.9Z".into(),
            request: request.clone(),
            before_check: Some(PageWaitRecheck {
                observed_at: "2026-11-13T10:00:00.2Z".into(),
                request: PageWaitRequestState::SameStatement,
                wait: PageWaitRelation::OriginalObserved,
            }),
            after_check: Some(PageWaitRecheck {
                observed_at: "2026-11-13T10:00:00.8Z".into(),
                request: PageWaitRequestState::SameStatement,
                wait: PageWaitRelation::OriginalObserved,
            }),
            statement_identity: None,
            plan_identity: None,
            index_operations: None,
            read_once: None,
            resource: resource.clone(),
            observed_address: Some(PageWaitAddress { database_id: 7, file_id: 1, page_id: 4144 }),
            resolution,
            target: None,
        };
        assert!(row.is_valid());
        let report = explain_observations::<_, _, ()>(&[&row], Some(&source), None).unwrap();
        assert_eq!(report.entries[0].observation_key, row.key().unwrap());
        assert_eq!(report.entries[0].request_key, row.request.key);
        assert!(report.entries[0].explanation.contains(&culprit_model::i18n::t(unresolved_message(resolution), &[])));
        assert!(!report.entries[0].explanation.contains("app.orders"));
        assert_eq!(report.entries[0].investigation, t!("view.page_waits.investigation.unresolved"));
    }
}

#[test]
fn a_page_that_was_read_after_its_wait_says_when_and_what_it_belonged_to() {
    let told = |table: Option<(&str, &str)>, wait_goes_on: bool| {
        let (database_id, page_id) = (if wait_goes_on { 2 } else { 5 }, 42);
        let mut row = crate::test_support::page_waits::observation();
        row.resource.native.id = format!("{database_id}:1:{page_id}");
        row.request.wait.as_mut().unwrap().identified_resources = vec![row.resource.clone()];
        row.observed_address = Some(PageWaitAddress { database_id, file_id: 1, page_id });
        if !wait_goes_on {
            let check = row.before_check.as_mut().unwrap();
            (check.request, check.wait) = (PageWaitRequestState::Missing, PageWaitRelation::Unqualified);
        }
        (row.after_check, row.statement_identity, row.plan_identity, row.target) = (None, None, None, None);
        row.resolution = PageWaitResolution::ReadOnce;
        let object = table.map(|(native, name)| PageWaitObject {
            native: NativeIdentity::new(native),
            schema: "sys".into(),
            name: name.into(),
            index_name: None,
        });
        let page = row.observed_address.unwrap();
        let (seen_at, read_at) = ("2026-11-13T09:59:30Z".into(), "2026-11-13T10:00:00.5Z".into());
        row.read_once = Some(PageReadOnce::new(page, seen_at, read_at, object));
        assert!(row.is_valid());
        let mut report = explain_observations::<_, _, ()>(&[&row], None, None).unwrap();
        let entry = report.entries.remove(0);
        (entry.explanation.to_string(), entry.investigation.to_string())
    };
    let next = t!("view.page_waits.unexplained.action").to_string();

    let (ended, action) = told(Some(("128", "orders")), false);
    assert!(ended.contains("sys.orders") && ended.contains("another table"), "{ended}");
    assert_eq!(action, next);
    let (free, action) = told(None, false);
    assert!(!free.contains("another table"), "{free}");
    assert_eq!(action, next);
    let (tempdb, action) = told(Some(("34", "sysschobjs")), true);
    assert!(tempdb.contains("sysschobjs") && !tempdb.contains("another table"), "{tempdb}");
    assert_ne!(action, next, "a system table of tempdb has its own advice");
}
