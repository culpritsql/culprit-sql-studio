use super::*;
use crate::{probe, read::ReadResult, sources};
use culprit_model::{Capability, ErrorDetail, Source, message, t};

fn identity(major: Option<&str>, version: &str, edition: i64) -> Rec {
    Rec::of(&[
        ("major", major.map_or(Val::Null, |v| Val::Text(v.into()))),
        ("version", Val::Text(version.into())),
        ("engine_edition", Val::Int(edition)),
        ("database_name", Val::Text("sample".into())),
        ("can_view_database_state", Val::Int(1)),
        ("can_view_server_state", Val::Null),
        ("can_showplan", Val::Int(0)),
        ("can_view_definition", Val::Null),
        ("rds", Val::Int(0)),
        ("user_name", Val::Text("monitor".into())),
        ("login_name", Val::Text("monitor".into())),
    ])
}

pub(crate) async fn probe_coverage(
    major: Option<&str>,
    version: &str,
    edition: i64,
    options: Option<ReadResult<Vec<Rec>>>,
) -> (probe::Probe, Coverage) {
    let mut replies = vec![Ok(vec![identity(major, version, edition)]), Ok(vec![])];
    replies.extend(options);
    let expected_reads = replies.len();
    let mut native = FakeRead::new(replies);
    let probe = probe::run(&mut native).await.unwrap();
    assert_eq!(native.calls.len(), expected_reads);
    let mut coverage = Coverage::default();
    crate::collect::query_store_account(&mut coverage, &probe);
    let mut replies = vec![Ok(vec![database()]), Ok(vec![scoped()])];
    if !probe.is_azure_sql_database() {
        replies.push(Ok(vec![server()]));
    }
    let mut settings = FakeRead::new(replies);
    collect_with(
        &mut settings,
        target(),
        probe.is_azure_sql_database(),
        &probe.query_store,
        &mut coverage,
        "test grant",
    )
    .await;
    (probe, coverage)
}

#[tokio::test]
async fn an_invalid_platform_stops_before_reading_any_optional_catalog() {
    let identity = identity(Some("16"), "16.0", 3);
    for edition in [Val::Null, Val::Text("3".into()), Val::Int(0), Val::Int(-1), Val::Int(i64::MAX)] {
        let row = replace(&identity, &[("engine_edition", edition)]);
        let mut reader = FakeRead::new(vec![Ok(vec![row])]);
        assert!(probe::run(&mut reader).await.is_err());
        assert_eq!(reader.calls.len(), 1);
    }
}

#[tokio::test]
async fn a_zero_edition_cannot_stand_in_for_an_unknown_platform_on_an_older_server() {
    let identity = identity(Some("12"), "", 0);
    let mut reader = FakeRead::new(vec![Ok(vec![identity])]);
    assert!(probe::run(&mut reader).await.is_err());
    assert_eq!(reader.calls.len(), 1);
}

#[tokio::test]
async fn a_malformed_major_does_not_fall_back_to_the_product_banner() {
    let identity = identity(Some("16"), "16.0", 3);
    for value in [Val::Text("0".into()), Val::Text("invalid".into()), Val::Bool(true), Val::Bytes(vec![0x16])] {
        let row = replace(&identity, &[("major", value)]);
        let mut reader = FakeRead::new(vec![Ok(vec![row])]);
        assert!(probe::run(&mut reader).await.is_err());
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
        let probe = probe::run(&mut native).await.unwrap();
        assert_eq!(probe.can_view_database_state, expected);
        assert_eq!(probe.can_view_server_state, expected);
        assert_eq!(probe.can_showplan, expected);
        assert_eq!(probe.can_view_definition, expected);
        assert_eq!(probe.capabilities.deployment, culprit_mssql_knowledge::platform::Deployment::Boxed);
        let (_, expected_missing) = probe::expected_capabilities(&probe);
        let mut coverage = Coverage::default();
        crate::collect::plan_cache_unreadable(&mut coverage, &probe);
        crate::collect::index_usage_unreadable(&mut coverage, &probe);
        crate::collect::server_state_unreadable(&mut coverage, &probe);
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
                assert_eq!(missing.reason.source(), Some(&probe::permission_unknown(permission)));
            }
        }
    }

    let mut native = FakeRead::new(vec![Ok(vec![replace(&row, &[("rds", Val::Null)])]), Ok(vec![])]);
    let error = probe::run(&mut native).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
}

pub(crate) fn assert_outcome(coverage: &Coverage, source: &Source, state: SourceState, reason: Option<&str>) {
    let outcomes = coverage.outcomes();
    let outcome = outcomes.iter().find(|row| row.source == source.name).unwrap();
    assert_eq!(outcome.state, state, "{}", source.name);
    assert_eq!(outcome.reason_text(), reason, "{}", source.name);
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
async fn timeout_cancellation_and_transient_errors_keep_their_safe_reasons() {
    let private = "PRIVATE transport details";
    for (error, cause) in [
        (crate::conn::server_error(1222, private.into()), "timeout"),
        (CollectionStop::Cancelled.error(), "cancelled"),
        (crate::conn::server_error(40501, private.into()), "connection"),
        (crate::conn::server_error(18456, private.into()), "login"),
    ] {
        let (_, coverage) = probe_coverage(Some("16"), "16.0", 3, Some(Err(error.into()))).await;
        let reason = t!("provider.mssql.capability.query_store_interrupted", cause = cause);
        for source in [&sources::QUERY_STORE, &sources::QUERY_STORE_SETTINGS] {
            assert_outcome(&coverage, source, SourceState::Unavailable, Some(&reason));
        }
        let (_, missing, notes) = coverage.finish();
        assert!(missing.iter().all(|item| item.fix.is_none() && item.action.is_none()));
        assert!(!format!("{missing:?}{notes:?}").contains(private));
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
async fn missing_options_on_a_potentially_supported_server_are_unavailable() {
    for (major, edition) in [("13", 3), ("12", 5), ("", 3), ("12", 73)] {
        for reply in [Ok(vec![]), Err(crate::conn::server_error(208, "PRIVATE invalid object".into()).into())] {
            let (_, coverage) = probe_coverage(Some(major), "", edition, Some(reply)).await;
            for source in [&sources::QUERY_STORE, &sources::QUERY_STORE_SETTINGS] {
                assert_outcome(
                    &coverage,
                    source,
                    SourceState::Unavailable,
                    Some(&t!("provider.mssql.capability.query_store_options")),
                );
            }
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
                assert!(probe::expected_capabilities(&probe).0.contains(&Capability::IntervalHistory));
            }
        }
    }
}

#[tokio::test]
async fn permission_denial_reaches_both_sources_without_native_error_text() {
    let reason = t!("provider.mssql.capability.query_store_unreadable");
    for (major, version, edition) in [
        (Some("16"), "16.0", 3),
        (Some("12"), "12.0", 5),
        (Some("12"), "12.0", 8),
        (None, "12.0.2000.8", 5),
        (None, "12.0.2000.8", 8),
        (None, "", 5),
        (None, "", 8),
    ] {
        let denied = crate::conn::server_error(229, "PRIVATE principal, database and object".into());
        let (probe, coverage) = probe_coverage(major, version, edition, Some(Err(denied.into()))).await;
        for source in [&sources::QUERY_STORE, &sources::QUERY_STORE_SETTINGS] {
            assert_outcome(&coverage, source, SourceState::Unavailable, Some(&reason));
        }
        assert_outcome(
            &coverage,
            &sources::SETTINGS,
            SourceState::Partial,
            Some(&t!("provider.mssql.settings.partial")),
        );
        let (have, missing) = probe::expected_capabilities(&probe);
        assert!(!have.contains(&Capability::IntervalHistory));
        let missing = missing.iter().find(|item| item.capability == Capability::IntervalHistory).unwrap();
        assert_eq!(missing.reason.text(), reason);
        assert_eq!(missing.action.as_ref().unwrap().sql, probe.monitoring_action());
        let (_, missing, notes) = coverage.finish();
        let query_store = missing.iter().find(|item| item.capability == Capability::IntervalHistory).unwrap();
        assert_eq!(query_store.action.as_ref().unwrap().sql, probe.monitoring_action());
        assert!(notes.iter().any(|note| note.collector == sources::QUERY_STORE.name && note.message.text() == reason));
        assert!(!format!("{missing:?}{notes:?}").contains("PRIVATE"));
    }
}
