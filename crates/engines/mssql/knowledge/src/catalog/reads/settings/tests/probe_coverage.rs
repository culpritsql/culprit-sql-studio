use crate::catalog::reads::settings::fixture::{assert_outcome, identity, options, probe_coverage};
use crate::probe::reads::QueryStoreProbe;
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadError;
use crate::session::scripted::{FakeRead, refusal};
use crate::sources;
use culprit_model::{Capability, Coverage, ErrorCode, ErrorDetail, SourceState, message, t};
use culprit_protocol::CollectionStop;

#[tokio::test]
async fn an_invalid_platform_stops_before_reading_any_optional_catalog() {
    let identity = identity(Some("16"), "16.0", 3);
    for edition in [Val::Null, Val::Text("3".into()), Val::Int(0), Val::Int(-1), Val::Int(i64::MAX)] {
        let row = replace(&identity, &[("engine_edition", edition)]);
        let mut reader = FakeRead::new(vec![Ok(vec![row])]);
        assert!(crate::probe::reads::run(&mut reader).await.is_err());
        assert_eq!(reader.calls.len(), 1);
    }
}

#[tokio::test]
async fn a_zero_edition_cannot_stand_in_for_an_unknown_platform_on_an_older_server() {
    let identity = identity(Some("12"), "", 0);
    let mut reader = FakeRead::new(vec![Ok(vec![identity])]);
    assert!(crate::probe::reads::run(&mut reader).await.is_err());
    assert_eq!(reader.calls.len(), 1);
}

#[tokio::test]
async fn a_malformed_major_does_not_fall_back_to_the_product_banner() {
    let identity = identity(Some("16"), "16.0", 3);
    for value in [Val::Text("0".into()), Val::Text("invalid".into()), Val::Bool(true), Val::Bytes(vec![0x16])] {
        let row = replace(&identity, &[("major", value)]);
        let mut reader = FakeRead::new(vec![Ok(vec![row])]);
        assert!(crate::probe::reads::run(&mut reader).await.is_err());
        assert_eq!(reader.calls.len(), 1);
    }
}

#[tokio::test]
async fn native_permission_nulls_are_unknown_and_measured_zeroes_are_denials() {
    let row = identity(Some("12"), "12.0.2000.8", 2);
    for (wire, expected) in [(Val::Null, None), (Val::Int(0), Some(false))] {
        let native_row = replace(
            &row,
            &[
                ("can_view_database_state", wire.clone()),
                ("can_view_server_state", wire.clone()),
                ("can_showplan", wire.clone()),
                ("can_view_definition", wire),
            ],
        );
        let mut native = FakeRead::new(vec![Ok(vec![native_row]), Ok(vec![])]);
        let probe = crate::probe::reads::run(&mut native).await.unwrap();
        assert_eq!(probe.can_view_database_state, expected);
        assert_eq!(probe.can_view_server_state, expected);
        assert_eq!(probe.can_showplan, expected);
        assert_eq!(probe.can_view_definition, expected);
        assert_eq!(probe.capabilities.deployment, crate::platform::Deployment::Boxed);
        let (_, expected_missing) = crate::probe::reads::expected_capabilities(&probe);
        let mut coverage = Coverage::default();
        crate::scan::coverage::not_asked(&mut coverage, &probe, &sources::PLAN_CACHE);
        crate::scan::coverage::index_usage_unreadable(&mut coverage, &probe);
        crate::scan::coverage::server_state_unreadable(&mut coverage, &probe);
        let (_, scan_missing, _) = coverage.finish();
        for missing in expected_missing.iter().chain(&scan_missing).filter(|missing| {
            matches!(
                missing.capability,
                Capability::Sessions
                    | Capability::EstimatedPlans
                    | Capability::PlanCache
                    | Capability::IndexUsage
                    | Capability::WaitStats
                    | Capability::MissingIndexes
            )
        }) {
            assert_eq!(missing.action.is_none(), expected.is_none(), "{:?}", missing.capability);
            if expected.is_none() {
                let permission = if missing.capability == Capability::EstimatedPlans {
                    "SHOWPLAN"
                } else {
                    "VIEW DATABASE STATE / VIEW SERVER STATE"
                };
                assert_eq!(missing.reason.source(), Some(&crate::probe::reads::permission_unknown(permission)));
            }
        }
    }

    let mut native = FakeRead::new(vec![Ok(vec![replace(&row, &[("rds", Val::Null)])]), Ok(vec![])]);
    let error = crate::probe::reads::run(&mut native).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
}

#[tokio::test]
async fn a_start_time_that_could_not_be_read_is_a_gap_and_not_a_silent_blank() {
    let started = NativeRow::of(&[("started_at", Val::Text("2026-03-04T11:00:00Z".into()))]);
    let refused = || Err(refusal(ErrorCode::PermissionDenied, 300));
    for (reply, started_at, gap) in
        [(Ok(vec![started]), Some("2026-03-04T11:00:00Z"), false), (Ok(vec![]), None, false), (refused(), None, true)]
    {
        let mut native = FakeRead::new(vec![Ok(vec![identity(Some("12"), "12.0.2000.8", 2)]), reply]);
        let probe = crate::probe::reads::run(&mut native).await.unwrap();
        let mut coverage = Coverage::default();
        crate::scan::coverage::server_start(&mut coverage, &probe);
        let outcomes = coverage.outcomes();
        let outcome = outcomes.iter().find(|outcome| outcome.source == sources::SERVER_START.name);
        assert_eq!(outcome.map(|outcome| outcome.state), gap.then_some(SourceState::Unavailable));
        assert_eq!(probe.started_at.unwrap_or_default().as_deref(), started_at);
    }
}

#[tokio::test]
async fn boxed_2014_has_no_query_store_source_or_settings() {
    for major in [Some("12"), None] {
        let (probe, coverage) = probe_coverage(major, "12.0.2000.8", 2, None).await;
        assert_eq!(probe.can_view_server_state, None);
        assert_eq!(probe.can_showplan, Some(false));
        assert_eq!(probe.can_view_definition, None);
        assert!(probe.can_read_dmvs());
        assert_outcome(
            &coverage,
            &sources::QUERY_STORE,
            SourceState::NotApplicable,
            Some(&t!("provider.mssql.capability.query_store_requires")),
        );
        assert_outcome(
            &coverage,
            &sources::QUERY_STORE_SETTINGS,
            SourceState::NotApplicable,
            Some(&t!("provider.mssql.settings.not_applicable")),
        );
        assert!(coverage.finish().2.is_empty());
    }
}

#[tokio::test]
async fn collection_stops_keep_their_catalog_message_in_each_saved_reason() {
    for (stop, expected) in [
        (CollectionStop::RowLimit, message!("collection.source_stopped")),
        (CollectionStop::CancellationUnconfirmed, message!("collection.cancellation_unconfirmed")),
        (CollectionStop::SourceNotReady, message!("collection.source_not_ready")),
    ] {
        let (probe, coverage) = probe_coverage(Some("16"), "16.0", 3, Some(Err(ReadError::Stopped(stop)))).await;
        let QueryStoreProbe::Failed(error) = &probe.query_store else { panic!("expected failed probe") };
        assert_eq!(error.detail, Some(ErrorDetail::CollectionStopped(stop)));
        let outcomes = coverage.outcomes();
        let (_, _, notes) = coverage.finish();
        for source in [&sources::QUERY_STORE, &sources::QUERY_STORE_SETTINGS] {
            let outcome = outcomes.iter().find(|row| row.source == source.name).unwrap();
            assert_eq!(outcome.state, SourceState::Unavailable);
            assert_eq!(outcome.reason.as_ref().unwrap().source(), Some(&expected));
            let note = notes.iter().find(|note| note.collector == source.name).unwrap();
            assert_eq!(note.message.source(), Some(&expected));
        }
    }
}

#[tokio::test]
async fn options_on_boxed_and_managed_servers_establish_the_native_mode() {
    for (major, edition) in [("13", 3), ("12", 5), ("12", 8)] {
        for mode in ["READ_WRITE", "READ_ONLY", "OFF"] {
            let options = replace(&options(), &[("actual_state_desc", Val::Text(mode.into()))]);
            let (probe, coverage) = probe_coverage(Some(major), "", edition, Some(Ok(vec![options]))).await;
            assert_outcome(&coverage, &sources::QUERY_STORE_SETTINGS, SourceState::Collected, None);
            assert_eq!(probe.query_store_readable(), mode != "OFF");
            if mode == "OFF" {
                assert_outcome(
                    &coverage,
                    &sources::QUERY_STORE,
                    SourceState::Unavailable,
                    Some(&t!("provider.mssql.capability.query_store_state", state = mode, native = mode)),
                );
            } else {
                // The options row permits a workload read. Only that read may record workload coverage.
                assert!(coverage.outcomes().iter().all(|row| row.source != sources::QUERY_STORE.name));
                assert!(crate::probe::reads::expected_capabilities(&probe).0.contains(&Capability::IntervalHistory));
            }
        }
    }
}
