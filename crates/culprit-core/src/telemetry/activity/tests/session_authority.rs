use super::{
    ActivityEvidence, ActivityObservation, ActivityPolicy, ActivitySessionContext, ActivityWaitOwner, blocked, idle,
    native_session_context, owner, request,
};
use crate::telemetry::CapturedActivity;
use crate::telemetry::MssqlDiagnosticFocus;
use crate::telemetry::{ActivityFrameEvidence, ActivityFrameRow, SourceObservation};
use crate::{blocking, telemetry::activity_frame::tests as frames};
use culprit_model::{
    NativeIdentity,
    coverage::UnreadAnswer,
    error::{DeclaredRight, SourceRefusal},
    identity::SessionLifecycle,
};
use culprit_postgres_knowledge::family::activity_point::BackendSample;
use std::collections::BTreeSet;

const LOGIN: &str = "2020-01-01T07:00:00.1533333";

#[test]
fn scoped_captured_blocking_matches_saved_for_each_engine() {
    use culprit_clickhouse_knowledge::evidence::clickhouse_running_actor;

    let expected_json = |g42: &str, k42: &str, g43: &str, k43: &str| {
        format!(
            r#"Object {{"chains": Array [Object {{"advice": String("Culprit could not safely match this blocker to its session details. Refresh the observation and verify its identity and visibility before attributing SQL or taking action."), "head": String("42"), "head_kind": String("unknown"), "head_ms": Null, "headline": String("Session 42 is reported as a blocker; 1 session waits behind it."), "lock": Null, "longest_wait_ms": Null, "status": String("info"), "transaction_ms": Null, "tree": Object {{"children": Array [Object {{"children": Array [], "context": Null, "key": String("{k43}"), "lock": Null, "owner": Object {{"generation": String("{g43}"), "id": String("43"), "kind": String("session")}}, "session": String("43"), "waits_for": Null}}], "context": Null, "key": String("{k42}"), "lock": Null, "owner": Object {{"generation": String("{g42}"), "id": String("42"), "kind": String("session")}}, "session": String("42"), "waits_for": Null}}, "wait_type": Null, "waiters": Number(1)}}], "waiting": Number(1)}}"#
        )
    };
    let mut checked = 0usize;
    for engine in culprit_portable_roster::builtin_roster().engines() {
        let id = engine.id();
        let mut head = request("42");
        let mut waiter = request("43");
        let expected = if id == culprit_portable_roster::engine_ids::MSSQL {
            Some(expected_json(
                LOGIN,
                "8556a5869de7c01e23a14e3ee86e02fc86c87faf7225bdc82fcda3f484e690db",
                LOGIN,
                "18dbe478f4c39773b783acce9a8e0ed3a15ea9477c5f08ce5788147ff7197d0a",
            ))
        } else if id == culprit_portable_roster::engine_ids::POSTGRES
            || id == culprit_portable_roster::engine_ids::YUGABYTE
        {
            let generation = "2020-01-01T11:50:00.000001Z";
            head.key.session.generation = generation.into();
            waiter.key.session.generation = generation.into();
            Some(expected_json(
                generation,
                "b2a3ec92e19d85da2ab572de4fd2c887ae97373b3192307c6f38c439ea9098df",
                generation,
                "ef529bedb2c7a70849bd81f6a67b6b5ccdbbbf3f3f3a1ab68eccd6d36a140bde",
            ))
        } else if id == culprit_portable_roster::engine_ids::MYSQL {
            let generation = "1001";
            head.key.session.generation = generation.into();
            waiter.key.session.generation = generation.into();
            Some(expected_json(
                generation,
                "c762ab3f5aefdc3dcc8256646a51e5efd9fdbe7b3c00150e116d1d92f0035010",
                generation,
                "8dea13426fa39b8b6e55e2240bf554730d563dc20ca393c24239011d019bd570",
            ))
        } else if id == culprit_portable_roster::engine_ids::CLICKHOUSE {
            head.key = clickhouse_running_actor("42", "query-42", "75000000").unwrap();
            waiter.key = clickhouse_running_actor("43", "query-43", "75000000").unwrap();
            Some(expected_json(
                &head.key.session.generation,
                "8ea98d93b720de6309eb2c413c390f33be194676747aa4454601e24fd7395210",
                &waiter.key.session.generation,
                "8b7fa1e8e6c751f4a8498fa829415391099770f13d27ba3c92acb8c7bab9a08e",
            ))
        } else {
            None
        };
        blocked(
            &mut waiter,
            vec![ActivityWaitOwner::Session { id: "42".into(), generation: Some(head.key.session.generation.clone()) }],
        );
        let rows = [head, waiter];
        let borrowed =
            rows.iter().map(|observation| ActivityFrameRow { observation, reference: None }).collect::<Vec<_>>();
        let mut source = frames::source(rows.len());
        source.target = if id == culprit_portable_roster::engine_ids::SQLITE {
            culprit_model::identity::DatabaseIdentity::file(id, "sample", "/fixtures/sample.sqlite".into()).into()
        } else {
            culprit_model::identity::DatabaseIdentity::server(id.clone(), "sample", "fixture.invalid", 1433, None)
                .into()
        };
        let frame = ActivityFrameEvidence::new(&source, &borrowed, true).unwrap();
        let scoped = blocking::analyze_activity_in(&frame, engine).unwrap();
        match expected {
            Some(saved) => assert_eq!(format!("{:?}", serde_json::to_value(scoped.unwrap()).unwrap()), saved),
            None => {
                assert!(scoped.is_none(), "SQLite has no session-generation rule and refuses absent native context")
            }
        }
        checked += 1;
    }
    assert_eq!(checked, 6);
}

#[test]
fn a_supplied_population_projects_only_the_existing_indexs_recorded_generation_refusals() {
    for (lifecycle, refused) in [
        (SessionLifecycle::Running, false),
        (SessionLifecycle::Unknown, false),
        (SessionLifecycle::Connecting, true),
        (SessionLifecycle::PoolResetPrelogin, true),
    ] {
        let original = request("42");
        let mut peer = original.clone();
        peer.key.request.as_mut().unwrap().id = "1".into();
        peer.session_context = Some(Box::new(ActivitySessionContext {
            lifecycle,
            login_age_ms: None,
            last_request_end_age_ms: None,
            client_library: None,
            client_process_id: None,
            native: None,
        }));
        let rows = [original.clone(), peer, request("43")];
        let before = rows.clone();
        let disqualified = ActivityEvidence::disqualified_session_generations_for_engine(
            &rows,
            &culprit_portable_roster::engine_ids::MSSQL,
        )
        .unwrap();
        let expected = if refused { BTreeSet::from([original.key.session]) } else { BTreeSet::new() };
        assert_eq!(disqualified, expected, "{lifecycle:?}");
        assert_eq!(rows, before, "original points are not filtered or rewritten");
    }
    let original = request("42");
    assert!(
        ActivityEvidence::disqualified_session_generations_for_engine(
            [&original, &original],
            &culprit_portable_roster::engine_ids::MSSQL
        )
        .is_err()
    );
    let mut foreign_generation = original.clone();
    foreign_generation.key.session.generation = "2020-01-01T07:05:00.1533333".into();
    assert!(
        ActivityEvidence::disqualified_session_generations_for_engine(
            [&original, &foreign_generation],
            &culprit_portable_roster::engine_ids::MSSQL
        )
        .is_err()
    );
    let mut malformed_unrelated = request("43");
    malformed_unrelated.key.session.id.clear();
    assert!(
        ActivityEvidence::disqualified_session_generations_for_engine(
            [&original, &malformed_unrelated],
            &culprit_portable_roster::engine_ids::MSSQL
        )
        .is_err()
    );
    assert!(
        ActivityEvidence::disqualified_session_generations_for_engine(
            std::iter::empty(),
            &culprit_portable_roster::engine_ids::MSSQL
        )
        .unwrap()
        .is_empty()
    );
}

#[test]
fn a_negative_mars_peer_disqualifies_the_whole_generation_before_any_selection_or_traversal() {
    for lifecycle in [SessionLifecycle::Unknown, SessionLifecycle::Connecting, SessionLifecycle::PoolResetPrelogin] {
        let mut positive = request("42");
        positive.statement_identity = Some(NativeIdentity::new("statement"));
        let mut peer = positive.clone();
        peer.key.request.as_mut().unwrap().id = "1".into();
        peer.session_context = Some(Box::new(ActivitySessionContext {
            lifecycle,
            login_age_ms: None,
            last_request_end_age_ms: None,
            client_library: None,
            client_process_id: None,
            native: None,
        }));
        blocked(&mut positive, vec![owner("43")]);
        let tail = idle("43");
        let rows = [positive.clone(), peer, tail.clone()];
        let source = frames::source(rows.len());
        let refs = frames::references(&source, &rows);
        let frame = ActivityFrameEvidence::new(&source, &frames::borrowed(&rows, &refs), true).unwrap();
        let negative = lifecycle != SessionLifecycle::Unknown;
        assert_eq!(frame.rows().count(), 3);
        assert_eq!(frame.has_session_generation_authority(&positive.key.session), !negative);
        assert_eq!(frame.session_generation_is_disqualified(&positive.key.session), negative);
        let selected = ActivityEvidence::select_frame(&frame, &ActivityPolicy::default(), |_| None).unwrap();
        assert_eq!(selected.conditions.contains_key(&positive.key), !negative);
        assert_eq!(selected.conditions.contains_key(&tail.key), !negative);
        assert_eq!(MssqlDiagnosticFocus::page_wait_task_requests(&frame).unwrap().is_empty(), negative);
        let mut waiter = request("44");
        blocked(&mut waiter, vec![owner("42")]);
        let all = [rows.to_vec(), vec![waiter]].concat();
        let edges =
            ActivityEvidence::blocking_observations_for_engine(&all, &culprit_portable_roster::engine_ids::MSSQL)
                .unwrap();
        let owner_edge = edges.iter().find(|edge| edge.waiter.session.id == "44").unwrap();
        assert_eq!(owner_edge.owner_observed, !negative);
    }
}

/// A login that may not see the transactions still sees that a session has one open. It can be the one of before.
#[test]
fn a_transaction_that_the_server_does_not_name_never_proves_that_another_one_is_over() {
    let open = idle("42");
    let mut nameless = open.clone();
    (nameless.key.transaction, nameless.transaction_age_ms) = (None, None);
    let mut without = nameless.clone();
    without.open_transactions = Some(0);
    let refused = SourceRefusal::missing_right(&[DeclaredRight::everywhere("SEE TRANSACTIONS")]);
    let refused = UnreadAnswer::Refused(Box::new(refused));
    for (seen, unread, is_over) in [
        (nameless.clone(), Some(refused.clone()), false),
        (nameless, None, true),
        (without, Some(refused.clone()), true),
        (idle("43"), Some(refused), true),
    ] {
        let rows = [seen];
        let mut source = frames::source(rows.len());
        source.partition = super::super::super::native_read_context::tests::read_context().partition;
        let SourceObservation::Activity { snapshot: native, header: None, scope: None } = &mut source.observation
        else {
            panic!()
        };
        native.epoch = source.partition.native_epoch().map(str::to_owned);
        native.coverage.unread_transactions = unread;
        let refs = frames::references(&source, &rows);
        let frame = ActivityFrameEvidence::new(&source, &frames::borrowed(&rows, &refs), true).unwrap();
        assert_eq!(frame.proves_absence(&open.key), is_over, "{:?}", rows[0].key);
    }
}

#[test]
fn recorded_negative_context_withdraws_authority_without_invalidating_or_rewriting_native_rows() {
    for (state, login) in [("Dormant", LOGIN), ("Preconnect", LOGIN), ("Sleeping", "1900-01-01T00:00:00.0000000")] {
        let mut row = idle("42");
        native_session_context(&mut row, state, login);
        assert!(row.is_valid(), "{state}");
        assert!(!row.has_session_generation_authority(), "{state}");
        let restored: ActivityObservation = serde_json::from_slice(&serde_json::to_vec(&row).unwrap()).unwrap();
        assert_eq!(restored, row);
        assert!(!restored.has_session_generation_authority());
    }
    let mut row = request("42");
    assert!(!row.has_session_generation_authority(), "unscoped absent metadata refuses by default");
    assert!(
        row.has_session_generation_authority_for_engine(&culprit_portable_roster::engine_ids::MSSQL),
        "unacquired metadata preserves the scoped native contract"
    );
    native_session_context(&mut row, "Running", LOGIN);
    assert!(row.is_valid() && row.has_session_generation_authority());
    row.session_context.as_deref_mut().unwrap().native = None;
    row.session_context.as_deref_mut().unwrap().lifecycle = SessionLifecycle::Unknown;
    assert!(!row.has_session_generation_authority());
    assert!(
        row.is_valid() && row.has_session_generation_authority_for_engine(&culprit_portable_roster::engine_ids::MSSQL)
    );
    for lifecycle in [SessionLifecycle::PoolResetPrelogin, SessionLifecycle::Connecting] {
        row.session_context.as_deref_mut().unwrap().lifecycle = lifecycle;
        assert!(row.is_valid(), "native detail is independently unavailable");
        assert!(!row.has_session_generation_authority_for_engine(&culprit_portable_roster::engine_ids::MSSQL));
        assert!(
            row.conditions_for_engine(&ActivityPolicy::default(), &culprit_portable_roster::engine_ids::MSSQL)
                .is_empty()
        );
    }
}

#[test]
fn a_canonical_idle_transaction_keeps_topology_but_cannot_supply_blocker_context_or_an_idle_incident() {
    let roster = culprit_portable_roster::builtin_roster();
    for (state, login) in
        [("Sleeping", LOGIN), ("Dormant", LOGIN), ("Preconnect", LOGIN), ("Sleeping", "1900-01-01T00:00:00.0000000")]
    {
        let mut head = idle("42");
        native_session_context(&mut head, state, login);
        head.statement = culprit_model::plan::DefinitionPayload::sql_with_grammar(
            "UPDATE sample SET amount = 4",
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
        );
        let mut waiter = request("43");
        blocked(
            &mut waiter,
            vec![ActivityWaitOwner::Session {
                id: head.key.session.id.clone(),
                generation: Some(head.key.session.generation.clone()),
            }],
        );
        let rows = [head.clone(), waiter];
        let mut source = frames::source(rows.len());
        source.partition = super::super::super::native_read_context::tests::read_context().partition;
        let SourceObservation::Activity { snapshot: native, header: None, scope: None } = &mut source.observation
        else {
            panic!()
        };
        native.epoch = source.partition.native_epoch().map(str::to_owned);
        let refs = frames::references(&source, &rows);
        let frame = ActivityFrameEvidence::new(&source, &frames::borrowed(&rows, &refs), true).unwrap();
        assert_eq!(frame.row(&head.key).unwrap().observation, &head, "original census body remains intact");
        let selected = ActivityEvidence::select_for_engine(
            &rows,
            &ActivityPolicy::default(),
            &culprit_portable_roster::engine_ids::MSSQL,
        )
        .unwrap();
        let established = head.has_session_generation_authority();
        assert_eq!(selected.blocking[0].owner_observed, established);
        assert_eq!(selected.conditions.contains_key(&head.key), established);
        let report = {
            let frame = &frame;
            crate::blocking::analyze_activity_in(
                frame,
                crate::test_support::engine(&roster, &frame.source().target.engine()),
            )
        }
        .unwrap()
        .unwrap();
        let chain = &report.chains[0];
        assert_eq!(chain.head, "42");
        assert_eq!(
            chain.head_kind,
            if established {
                culprit_protocol::blocking::HeadKind::IdleInTransaction
            } else {
                culprit_protocol::blocking::HeadKind::Unknown
            }
        );
        assert_eq!(chain.tree.context.is_some(), established);
        assert_eq!(chain.tree.children.len(), 1);
        assert_eq!(chain.tree.children[0].session, "43");
    }
}

#[test]
fn a_known_unestablished_middle_row_cannot_transfer_blocking_authority_to_another_idle_transaction() {
    for middle_has_request in [false, true] {
        for lifecycle in [SessionLifecycle::Idle, SessionLifecycle::Connecting, SessionLifecycle::PoolResetPrelogin] {
            let mut waiter = request("1");
            blocked(&mut waiter, vec![owner("2")]);
            let mut middle = request("2");
            if !middle_has_request {
                middle.key.request = None;
                middle.request_counters = None;
                middle.idle = true;
            }
            middle.session_context = Some(Box::new(ActivitySessionContext {
                lifecycle,
                login_age_ms: None,
                last_request_end_age_ms: None,
                client_library: None,
                client_process_id: None,
                native: None,
            }));
            blocked(&mut middle, vec![owner("3")]);
            let head = idle("3");
            let rows = [waiter, middle.clone(), head.clone()];
            let evidence = ActivityEvidence::select_for_engine(
                &rows,
                &ActivityPolicy::default(),
                &culprit_portable_roster::engine_ids::MSSQL,
            )
            .unwrap();
            let established = lifecycle == SessionLifecycle::Idle;
            assert!(evidence.observations.iter().any(|row| row.key == middle.key), "raw middle context is retained");
            assert_eq!(evidence.conditions.contains_key(&head.key), established);
            assert_eq!(
                ActivityEvidence::context_for_engine(
                    &rows,
                    &BTreeSet::from([rows[0].key.clone()]),
                    &culprit_portable_roster::engine_ids::MSSQL
                )
                .unwrap()
                .contains(&head.key),
                established
            );
            let edges =
                ActivityEvidence::blocking_observations_for_engine(&rows, &culprit_portable_roster::engine_ids::MSSQL)
                    .unwrap();
            assert_eq!(edges.iter().any(|edge| edge.waiter == middle.key), middle_has_request && established);
        }
    }
}

#[test]
fn borrowed_generation_refusals_preserve_repeated_workers_without_claiming_a_complete_activity_frame() {
    let positive = request("42");
    let mut negative = positive.clone();
    negative.key.request.as_mut().unwrap().id = "1".into();
    negative.session_context = Some(Box::new(ActivitySessionContext {
        lifecycle: SessionLifecycle::PoolResetPrelogin,
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: None,
    }));
    let observed = ActivityEvidence::observed_session_generation_refusals_for_engine(
        [&positive, &positive, &negative],
        &culprit_portable_roster::engine_ids::MSSQL,
    )
    .unwrap();
    assert_eq!(observed, BTreeSet::from([positive.key.session.clone()]));
    negative.key.session.generation = "2020-01-01T07:05:00.1533333".into();
    let other = ActivityEvidence::observed_session_generation_refusals_for_engine(
        [&positive, &positive, &negative],
        &culprit_portable_roster::engine_ids::MSSQL,
    )
    .unwrap();
    assert!(!other.contains(&positive.key.session));
    assert!(other.contains(&negative.key.session));
    assert!(
        ActivityEvidence::observed_session_generation_refusals_for_engine(
            [&positive, &positive],
            &culprit_portable_roster::engine_ids::MSSQL
        )
        .unwrap()
        .is_empty()
    );
    assert!(
        ActivityEvidence::disqualified_session_generations_for_engine(
            [&positive, &positive],
            &culprit_portable_roster::engine_ids::MSSQL
        )
        .is_err()
    );
    let mut invalid = positive.clone();
    invalid.key.session.id.clear();
    assert!(
        ActivityEvidence::observed_session_generation_refusals_for_engine(
            [&positive, &invalid],
            &culprit_portable_roster::engine_ids::MSSQL
        )
        .is_err()
    );
}

#[test]
fn postgres_and_yugabyte_session_generation_requires_canonical_utc_z() {
    let roster = culprit_portable_roster::builtin_roster();
    for id in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
        let profile = roster.require(&id).unwrap().spec();
        for valid in ["2020-01-01T11:50:00.000000Z", "2020-01-01T11:50:00.000001Z"] {
            let mut row = request("42");
            row.key.session.generation = valid.into();
            assert!(row.has_session_generation_authority_for_profile(profile), "{id:?} should accept {valid:?}");
        }
        for invalid in [
            "2020-01-01T11:50:00Z",
            "2020-01-01T11:50:00.0Z",
            "2020-01-01T11:50:00.00000Z",
            "2020-01-01T11:50:00.0000000Z",
            "2020-01-01T11:50:00.000000000Z",
            "2020-01-01T11:50:00.1Z",
            "2020-01-01T11:50:00.100000000Z",
            "2020-01-01T11:50:60.000000Z",
            "2020-01-01T11:50:60Z",
            "2020-01-01T11:50:00+02:00",
            "2020-01-01T11:50:00-05:00",
            "2020-01-01T11:50:00+00:00",
            "2020-01-01T11:50:00-00:00",
            "2020-01-01T11:50:00",
            "2020-01-01 11:50:00Z",
            "2020-01-01t11:50:00z",
        ] {
            let mut row = request("42");
            row.key.session.generation = invalid.into();
            assert!(!row.has_session_generation_authority_for_profile(profile), "{id:?} must reject {invalid:?}");
        }
    }
}

#[test]
fn invalid_activity_key_refuses_session_generation_authority_even_with_native_context() {
    use crate::telemetry::activity::session_context::SessionNativeContext;
    use culprit_model::NativeActivityIdentity;
    use culprit_mysql_knowledge::session_context::MysqlSessionContext;

    let roster = culprit_portable_roster::builtin_roster();
    let mut mssql = request("42");
    native_session_context(&mut mssql, "Running", LOGIN);

    let mut postgres = request("42");
    postgres.key.session.generation = "2020-01-01T11:50:00.000001Z".into();
    postgres.session_context = Some(Box::new(ActivitySessionContext {
        lifecycle: SessionLifecycle::Running,
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: Some(Box::new(SessionNativeContext::Postgres(BackendSample {
            database_oid: Some("16384".into()),
            database_name: Some("shop".into()),
            backend_type: Some("client backend".into()),
            ..Default::default()
        }))),
    }));

    let mut mysql = request("42");
    mysql.key.session.generation = "1001".into();
    mysql.session_context = Some(Box::new(ActivitySessionContext {
        lifecycle: SessionLifecycle::Running,
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: Some(Box::new(SessionNativeContext::Mysql(MysqlSessionContext {
            default_database: Some("shop".into()),
            request_schema: None,
            thread_type: Some("FOREGROUND".into()),
            thread_name: Some("thread/sql/one_connection".into()),
            last_statement_ms: None,
            unseen_owners: Default::default(),
            unnamed_waiters: None,
            waiters: None,
        }))),
    }));

    let cases: [(&str, culprit_model::EngineId, ActivityObservation); 3] = [
        ("mssql", culprit_portable_roster::engine_ids::MSSQL, mssql),
        ("postgres", culprit_portable_roster::engine_ids::POSTGRES, postgres),
        ("mysql", culprit_portable_roster::engine_ids::MYSQL, mysql),
    ];

    for (label, engine_id, base) in cases {
        let profile = roster.require(&engine_id).unwrap().spec();
        assert!(base.key.is_valid(), "{label} baseline valid");
        assert!(base.has_session_generation_authority(), "{label} baseline unscoped native");
        assert!(base.has_session_generation_authority_for_profile(profile), "{label} baseline scoped");

        let mut empty_session_id = base.clone();
        empty_session_id.key.session.id.clear();

        let mut empty_request_id = base.clone();
        empty_request_id.key.request = Some(NativeActivityIdentity { id: String::new(), generation: "g".into() });

        let mut request_and_tx = base.clone();
        request_and_tx.key.transaction = Some("tx-1".into());

        for (kind, corrupt) in [
            ("empty_session_id", empty_session_id),
            ("empty_request_id", empty_request_id),
            ("request_and_tx", request_and_tx),
        ] {
            assert!(!corrupt.key.is_valid(), "{label}/{kind} key must be invalid");
            assert!(
                !corrupt.has_session_generation_authority(),
                "{label}/{kind} unscoped authority must refuse invalid key"
            );
            assert!(
                !corrupt.has_session_generation_authority_for_profile(profile),
                "{label}/{kind} scoped authority must refuse invalid key"
            );
        }
    }
}

#[test]
fn activity_observation_is_not_an_unscoped_activity_frame_participant() {
    struct Probe<T>(std::marker::PhantomData<T>);
    trait NotParticipant {
        fn is_unscoped_participant(&self) -> bool {
            false
        }
    }
    impl<T> NotParticipant for &Probe<T> {}
    trait IsParticipant {
        fn is_unscoped_participant(&self) -> bool {
            true
        }
    }
    impl<T: culprit_protocol::activity::ActivityFrameParticipant> IsParticipant for Probe<T> {}

    // Non-participant baseline proves the autoref probe returns false when the trait is absent.
    assert!(!(&Probe::<()>(std::marker::PhantomData)).is_unscoped_participant());
    // Single-engine native points carry their own engine's generation authority contract.
    assert!(Probe::<culprit_mssql::activity::MssqlActivityPoint>(std::marker::PhantomData).is_unscoped_participant());
    assert!(
        Probe::<culprit_postgres_knowledge::backend_activity::BackendPoint>(std::marker::PhantomData)
            .is_unscoped_participant()
    );
    assert!(
        Probe::<culprit_mysql_knowledge::activity::MysqlActivityPoint>(std::marker::PhantomData)
            .is_unscoped_participant()
    );
    // Core's cross-engine ActivityObservation must not implement ActivityFrameParticipant, so
    // unscoped ActivityIndex::new and bounded_context_for cannot compile for ActivityObservation.
    assert!(!(&Probe::<ActivityObservation>(std::marker::PhantomData)).is_unscoped_participant());
}
