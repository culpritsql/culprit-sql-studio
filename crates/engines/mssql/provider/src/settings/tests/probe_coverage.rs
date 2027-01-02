use super::*;
use crate::{probe, sources};
use culprit_model::{Capability, t};
use culprit_mssql_knowledge::catalog::reads::settings::fixture::{assert_outcome, probe_coverage};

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
async fn missing_options_on_a_potentially_supported_server_are_unavailable() {
    for (major, edition) in [("14", 3), ("12", 5), ("", 3), ("12", 73)] {
        let unread = t!("provider.mssql.capability.query_store_options");
        let empty = format!("{unread} The server's answer couldn't be used. It should have 1 row, but none came.");
        let refused = crate::conn::server_error(208, "PRIVATE invalid object".into());
        for (reply, reason) in [(Ok(vec![]), empty), (Err(refused.into()), unread)] {
            let (_, coverage) = probe_coverage(Some(major), "", edition, Some(reply)).await;
            for source in [&sources::QUERY_STORE, &sources::QUERY_STORE_SETTINGS] {
                assert_outcome(&coverage, source, SourceState::Unavailable, Some(&reason));
            }
        }
    }
}

#[tokio::test]
async fn permission_denial_reaches_both_sources_without_native_error_text() {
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
            let reason = source.closed_message(&[]).render();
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
        let reason = probe.closed_message(&sources::QUERY_STORE).render();
        let missing = missing.iter().find(|item| item.capability == Capability::IntervalHistory).unwrap();
        assert_eq!(missing.reason.text(), reason);
        assert_eq!(missing.action.as_ref().unwrap().sql, probe.monitoring_action());
        let closed = coverage.closed();
        let closes = |source: &culprit_model::Source| {
            closed.iter().flat_map(|closed| &closed.sources).any(|one| one.source == source.name)
        };
        assert!(closes(&sources::QUERY_STORE) && closes(&sources::QUERY_STORE_SETTINGS), "{closed:?}");
        let (_, missing, notes) = coverage.finish();
        let query_store = missing.iter().find(|item| item.capability == Capability::IntervalHistory).unwrap();
        assert_eq!(query_store.action.as_ref().unwrap().sql, probe.monitoring_action());
        assert!(!format!("{missing:?}{notes:?}{closed:?}").contains("PRIVATE"));
    }
}
