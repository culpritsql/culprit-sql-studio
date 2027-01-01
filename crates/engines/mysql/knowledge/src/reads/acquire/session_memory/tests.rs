use super::*;
use crate::reads::session::Value;
#[cfg(test)]
use crate::reads::{native::error_log::context::tests as instance_rows, testing::Read};
use crate::reads::{native::session_memory::tests as native_rows, session::Rec};
#[cfg(test)]
use culprit_model::SourceState;
#[cfg(test)]
use culprit_protocol::SourceShutdown;

#[test]
fn scan_and_collection_share_native_ceilings_while_preserving_every_stricter_caller_field() {
    for requested in [
        CollectionBudget::default(),
        CollectionBudget {
            max_snapshot_rows: 10_000,
            page_rows: 1000,
            max_queries: 1000,
            page_bytes: 8 * 1024 * 1024,
            total_bytes: 1024 * 1024 * 1024,
            statement_timeout_ms: 60_000,
            total_timeout_ms: 120_000,
            ..Default::default()
        },
    ] {
        let actual = bounded_budget(&requested);
        actual.validate().unwrap();
        assert_eq!(actual.max_snapshot_rows, 128);
        assert_eq!(actual.page_rows, 128);
        assert_eq!(actual.max_queries, 24);
        assert_eq!(actual.page_bytes, 1024 * 1024);
        assert_eq!(actual.total_bytes, 8 * 1024 * 1024);
        assert_eq!(actual.statement_timeout_ms, 2000);
        assert_eq!(actual.total_timeout_ms, 10_000);
    }
    let strict = CollectionBudget {
        max_snapshot_rows: 1,
        page_rows: 1,
        max_queries: 1,
        page_bytes: 1024,
        total_bytes: 2048,
        max_sql_bytes: 1024,
        max_plan_bytes: 1024,
        max_pages: 1,
        statement_timeout_ms: 1,
        total_timeout_ms: 2,
    };
    strict.validate().unwrap();
    assert_eq!(bounded_budget(&strict), strict);
}

pub fn frame() -> Vec<Result<Vec<Rec>>> {
    let mut replies = native_rows::context_rows();
    replies.push(Ok(vec![native_rows::thread_row(120, Value::UInt(75), true, Value::UInt(4096))]));
    replies.push(Ok(vec![native_rows::event_row(120, 5, Value::Null, Value::UInt(999), false)]));
    replies.extend(native_rows::context_rows_at("2026-11-13T10:00:00.123459Z"));
    replies
}

#[test]
fn default_and_native_unsupported_profiles_open_no_session_and_return_explicit_coverage() {
    crate::reads::testing::complete(async {
        for (requested, availability, expected) in [
            (false, native_memory::Availability::Available, SourceState::NotApplicable),
            (true, native_memory::Availability::UnsupportedProduct, SourceState::NotApplicable),
            (true, native_memory::Availability::UnsupportedVersion, SourceState::NotApplicable),
            (true, native_memory::Availability::InstrumentationDisabled, SourceState::Unavailable),
        ] {
            let mut reader = Read::default();
            let (snapshot, coverage) = collect_from(confirmed_capture(&mut reader), requested, availability).await;
            assert!(snapshot.is_none());
            assert_eq!(coverage.outcomes()[0].state, expected);
            assert!(reader.queries.is_empty());
            assert_eq!(reader.closed, 0);
        }
    });
}

#[test]
fn opt_in_spec_scan_projection_preserves_shared_native_identity_exact_allocations_and_independent_context() {
    crate::reads::testing::complete(async {
        let mut reader = Read::with(frame());
        let (snapshot, coverage) =
            collect_from(confirmed_capture(&mut reader), true, native_memory::Availability::Available).await;
        let snapshot = snapshot.unwrap();
        assert!(snapshot.is_valid());
        assert_eq!(snapshot.resource, instance_rows::resource());
        let row = &snapshot.observations[0];
        assert_eq!(row.identity.id, "120");
        assert_eq!(row.identity.qualifiers["server_uuid"], instance_rows::UUID);
        assert_eq!(row.identity.qualifiers["server_started_second"], "9900");
        assert_eq!(row.session.id, "75");
        assert_eq!(row.session.generation, "120");
        assert_eq!(row.current_bytes.as_deref(), Some("4096"));
        assert_eq!(row.controlled_current_bytes.as_deref(), Some("0"));
        assert_eq!(row.high_water_bytes.as_deref(), Some("18446744073709551615"));
        assert!(row.tracking_enabled);
        let event = row.current_context.as_ref().unwrap();
        assert_eq!(event.request.id, "5");
        assert_ne!(event.observed_at, row.observed_at);
        assert_eq!(row.native_properties["INSTRUMENTED"], "YES");
        let outcomes = coverage.outcomes();
        assert_eq!(
            outcomes.iter().map(|source| source.source.as_str()).collect::<Vec<_>>(),
            [crate::reads::sources::SESSION_MEMORY.name]
        );
        assert_eq!(coverage.outcomes()[0].state, SourceState::Collected);
        assert_eq!(reader.queries.len(), 10);
        assert_eq!(reader.closed, 1);
    });
}

#[test]
fn only_confirmed_shutdown_can_release_provisional_scan_evidence() {
    crate::reads::testing::complete(async {
        let mut reader = Read::with(frame());
        reader.shutdown = Some(SourceShutdown::Unconfirmed);
        let (snapshot, coverage) =
            collect_from(confirmed_capture(&mut reader), true, native_memory::Availability::Available).await;
        assert!(snapshot.is_none());
        assert_eq!(coverage.outcomes()[0].state, SourceState::Unavailable);
        assert_eq!(reader.closed, 1);
    });
}

#[test]
fn expected_resource_is_checked_before_data_and_final_native_identity_changes_discard_rows() {
    crate::reads::testing::complete(async {
        let mut other = instance_rows::resource();
        other.native.id = "f54a461c-0001-4000-8000-000000000002".into();
        let mut reader = Read::with(native_rows::context_rows());
        assert_eq!(
            capture(&mut reader, 2, Some(&other)).await.err().unwrap().detail,
            CollectionStop::SourceChanged.error().detail
        );
        assert_eq!(reader.queries.len(), 4);
        for boundary in [6, 7, 8, 9] {
            let mut replies = frame();
            replies[boundary] = match boundary {
                6 => Ok(vec![instance_rows::platform("8.4.1", true)]),
                7 => Ok(vec![instance_rows::configuration("f54a461c-0001-4000-8000-000000000002", "")]),
                8 => Ok(vec![instance_rows::process(10_000, 99)]),
                _ => Ok(native_rows::consumer_rows(false, true, true)),
            };
            let mut reader = Read::with(replies);
            let (snapshot, coverage) =
                collect_from(confirmed_capture(&mut reader), true, native_memory::Availability::Available).await;
            assert!(snapshot.is_none(), "source context boundary {boundary}");
            assert_eq!(coverage.outcomes()[0].state, SourceState::Unavailable);
            assert_eq!(reader.closed, 1);
        }
    });
}

#[test]
fn only_the_verified_data_connection_is_excluded_and_unqualified_numeric_ids_remain() {
    crate::reads::testing::complete(async {
        let mut replies = frame();
        replies[4] = Ok(vec![
            native_rows::thread_row(120, Value::UInt(75), true, Value::UInt(4096)),
            native_rows::thread_row(121, Value::UInt(76), true, Value::UInt(8192)),
            native_rows::thread_row(122, Value::UInt(55), true, Value::UInt(16384)),
        ]);
        let mut reader = Read::with(replies);
        let captured = capture(&mut reader, 3, None).await.unwrap();
        assert_eq!(
            captured.snapshot.observations.iter().map(|row| row.session.id.as_str()).collect::<Vec<_>>(),
            ["75", "76"]
        );
        assert!(reader.queries.iter().all(|(sql, _, _)| !sql.contains("session_connect_attrs")));
    });
}

#[test]
fn disabled_native_tracking_is_reported_even_when_no_foreground_session_was_retained() {
    crate::reads::testing::complete(async {
        let mut replies = native_rows::context_rows();
        replies[3] = Ok(native_rows::consumer_rows(false, true, true));
        replies.push(Ok(vec![]));
        let mut after = native_rows::context_rows_at("2026-11-13T10:00:00.123459Z");
        after[3] = Ok(native_rows::consumer_rows(false, true, true));
        replies.extend(after);
        let mut reader = Read::with(replies);
        let (snapshot, coverage) =
            collect_from(confirmed_capture(&mut reader), true, native_memory::Availability::Available).await;
        assert!(snapshot.unwrap().observations.is_empty());
        assert_eq!(coverage.outcomes()[0].state, SourceState::Partial);
        let reason = culprit_model::t!("provider.mysql.session_memory.tracking_disabled");
        assert_eq!(coverage.outcomes()[0].reason_text(), Some(reason.as_str()));
        assert_eq!(reader.queries.len(), 9);
    });
}

#[test]
fn missing_statement_permission_preserves_session_facts_as_partial_without_fabricating_context() {
    crate::reads::testing::complete(async {
        let mut replies = frame();
        replies[5] = Err(Error::new(ErrorCode::PermissionDenied, "native event source denied"));
        let mut reader = Read::with(replies);
        let (snapshot, coverage) =
            collect_from(confirmed_capture(&mut reader), true, native_memory::Availability::Available).await;
        let snapshot = snapshot.unwrap();
        assert_eq!(snapshot.observations[0].current_bytes.as_deref(), Some("4096"));
        assert!(snapshot.observations[0].current_context.is_none());
        assert_eq!(coverage.outcomes()[0].state, SourceState::Partial);
        assert_eq!(reader.queries.len(), 10, "a drained permission error allows native identity verification");
        assert_eq!(reader.closed, 1);
        let (_, _, notes) = coverage.finish();
        assert!(notes.iter().any(|note| note.message.text().contains("native event source denied")));
    });
}

#[test]
fn terminal_read_failures_stop_at_each_boundary_without_followup_metadata_or_fallbacks() {
    crate::reads::testing::complete(async {
        for boundary in 0..10 {
            let mut replies = frame();
            replies[boundary] = Err(CollectionStop::CancellationUnconfirmed.error());
            let mut reader = Read::with(replies);
            let (snapshot, coverage) =
                collect_from(confirmed_capture(&mut reader), true, native_memory::Availability::Available).await;
            assert!(snapshot.is_none(), "source boundary {boundary}");
            assert_eq!(coverage.outcomes()[0].state, SourceState::Unavailable);
            assert_eq!(reader.queries.len(), boundary + 1);
            assert_eq!(reader.closed, 1);
        }
    });
}

#[test]
fn a_native_limit_witness_stays_partial_while_a_drained_empty_population_is_empty_at_capture_only() {
    crate::reads::testing::complete(async {
        let mut replies = frame();
        replies[4] = Ok((0..=native_memory::MAX_ROWS)
            .map(|index| {
                native_rows::thread_row(index as u64 + 120, Value::UInt(index as u64 + 75), true, Value::UInt(1))
            })
            .collect());
        let mut reader = Read::with(replies);
        let (snapshot, coverage) =
            collect_from(confirmed_capture(&mut reader), true, native_memory::Availability::Available).await;
        assert_eq!(snapshot.unwrap().observations.len(), native_memory::MAX_ROWS);
        assert_eq!(coverage.outcomes()[0].state, SourceState::Partial);
        let mut replies = native_rows::context_rows();
        replies.push(Ok(vec![]));
        replies.extend(native_rows::context_rows());
        let mut reader = Read::with(replies);
        let (snapshot, coverage) =
            collect_from(confirmed_capture(&mut reader), true, native_memory::Availability::Available).await;
        assert!(snapshot.unwrap().observations.is_empty());
        assert_eq!(coverage.outcomes()[0].state, SourceState::Empty);
        assert_eq!(reader.queries.len(), 9);
    });
}

/// The server counts the memory, and it doesn't say what the sessions run.
#[test]
fn a_collected_read_is_partial_as_long_as_the_server_keeps_no_statements() {
    crate::reads::testing::complete(async {
        for keeps_statements in [true, false] {
            let consumers = || Ok(native_rows::consumer_rows(true, true, keeps_statements));
            let mut before = frame();
            let mut after = before.split_off(6);
            (before[3], after[3]) = (consumers(), consumers());
            if !keeps_statements {
                before.pop();
            }
            before.extend(after);
            let captured = capture(&mut Read::with(before), native_memory::MAX_ROWS, None).await.unwrap();
            assert_eq!(captured.snapshot.observations.len(), 1);
            let why = (!keeps_statements).then_some(WhyPartial::FilteredLog);
            assert_eq!(captured.source_coverage().why_partial, why);
        }
    });
}
