//! A page that could not be read still names the request that waits for it.
use crate::{
    activity::MssqlActivityPoint,
    request_work::page_waits::{
        PageWaitAddress, PageWaitObservation, PageWaitRecheck, PageWaitRelation, PageWaitRequestState,
        PageWaitResolution,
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
