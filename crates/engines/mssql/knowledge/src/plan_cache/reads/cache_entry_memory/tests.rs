use super::declared::CacheEntryMemory;
use super::fixture::{AT, focus, native_rows, recorded_statement, statement_row};
use super::*;
use crate::capture_recipes::CaptureRead;
use crate::local_source::Context;
use crate::plan_cache::reads::cached_statements;
use crate::row::{Val, replace};
use crate::session::scripted::FakeRead;
use crate::sql_parameter::SqlParameter;
use crate::test_support::played::{Session, opening_of, take};
use crate::test_support::recorded::{HOST, PORT, Recorded};
use culprit_model::Counter;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext};

#[tokio::test]
async fn the_selected_multi_statement_entry_is_counted_once_and_cache_lookups_are_not_executions() {
    let focus = focus().await;
    let mut reader = FakeRead::new(vec![Ok(native_rows())]);
    let point = read(&mut reader, &focus, &CollectionBudget::default()).await.unwrap();
    assert_eq!(point.entries.len(), 1);
    let entry = &point.entries[0];
    assert_eq!(entry.size_bytes, Counter::new(32_768));
    assert_eq!(entry.lookup_count, Counter::new(1));
    assert_eq!(entry.statements.len(), 2);
    assert!(entry.statements.iter().all(|statement| statement.statement.is_available()));
    assert_eq!(reader.calls.len(), 1);
    let call = &reader.calls[0];
    assert!(call.sql.contains("sys.dm_exec_plan_attributes(selected.plan_handle)"));
    assert!(call.sql.contains("cp.plan_handle=selected.plan_handle"));
    assert!(call.sql.contains("qs.plan_generation_num=selected.generation"));
    assert!(call.sql.contains("qs.sql_handle=selected.sql_handle"));
    assert!(call.sql.contains("CONVERT(int,db.native_value)=DB_ID()"));
    assert!(call.sql.contains("OPTION(MAXDOP 1,LOOP JOIN)"));
    for forbidden in ["sys.dm_exec_query_plan", "sys.dm_exec_text_query_plan", "GROUP BY", "ORDER BY", "SUM(", "EXEC("]
    {
        assert!(!call.sql.contains(forbidden), "{forbidden}");
    }
}

#[tokio::test]
async fn fractional_creation_selectors_keep_native_identity_and_use_datetime_comparisons() {
    let original = focus().await;
    for fraction in ["003", "007", "333"] {
        let created = format!("2019-12-31T22:00:00.{fraction}");
        let mut rows = native_rows();
        for row in &mut rows[1..3] {
            *row = replace(row, &[("creation_time", Val::Text(created.clone()))]);
        }
        let mut focus = original.clone();
        focus.statements = rows[1..3].iter().map(|row| cached_statements::context(row).unwrap()).collect();
        let mut reader = FakeRead::new(vec![Ok(rows)]);
        let point = read(&mut reader, &focus, &CollectionBudget::default()).await.unwrap();
        assert_eq!(point.entries[0].statements.len(), 2);
        for (observed, selected) in point.entries[0].statements.iter().zip(&focus.statements) {
            assert_eq!(observed.context.identity, selected.identity);
        }
        let call = &reader.calls[0];
        let SqlParameter::Text(selection) = &call.parameters[0] else { panic!() };
        assert!(selection.contains(&focus.statements[0].identity.created_without_offset));
        assert!(call.sql.contains("created datetime,generation"));
        assert!(call.sql.contains("CONVERT(datetime,n.x.value('@created[1]'"));
        assert!(call.sql.contains("qs.creation_time=selected.created"));
    }
}

#[tokio::test]
async fn missing_or_duplicate_selectors_do_no_native_work() {
    let mut focus = focus().await;
    let mut reader = FakeRead::new(vec![]);
    focus.statements.clear();
    assert!(read(&mut reader, &focus, &CollectionBudget::default()).await.is_err());
    focus.statements.push(cached_statements::context(&statement_row(0, 14)).unwrap());
    focus.statements.push(focus.statements[0].clone());
    assert!(read(&mut reader, &focus, &CollectionBudget::default()).await.is_err());
    assert!(reader.calls.is_empty());
}

#[tokio::test]
async fn native_metric_changes_are_allowed_but_changed_keys_and_statement_incarnations_are_not() {
    let focus = focus().await;
    let initial = decode(native_rows(), &focus, &CollectionBudget::default()).unwrap();
    let mut volatile = native_rows();
    volatile[3] = replace(
        &volatile[3],
        &[("usecounts", Val::Int(100)), ("refcounts", Val::Int(8)), ("size_in_bytes", Val::Int(65536))],
    );
    let later = decode(volatile, &focus, &CollectionBudget::default()).unwrap();
    assert!(same_bindings(&initial, &later));
    let mut changed = native_rows();
    changed[4] = replace(&changed[4], &[("attribute_value", Val::Text("252".into()))]);
    assert!(!same_bindings(&initial, &decode(changed, &focus, &CollectionBudget::default()).unwrap()));
    let mut unknown = native_rows();
    unknown[4] = replace(&unknown[4], &[("attribute_value", Val::Null)]);
    assert!(!same_bindings(&initial, &decode(unknown, &focus, &CollectionBudget::default()).unwrap()));
    for field in ["plan_generation_num", "statement_start_offset"] {
        let mut changed = native_rows();
        changed[1] = replace(&changed[1], &[(field, Val::Int(9))]);
        assert!(decode(changed, &focus, &CollectionBudget::default()).is_err(), "{field}");
    }
}

#[tokio::test]
async fn missing_keys_clock_conflicts_duplicates_and_unrequested_entries_are_explicit_failures() {
    let focus = focus().await;
    let mut duplicate = native_rows();
    duplicate.push(duplicate[3].clone());
    assert!(decode(duplicate, &focus, &CollectionBudget::default()).is_err());
    let mut wrong = native_rows();
    wrong[3] = replace(&wrong[3], &[("plan_handle", Val::Text("0x0103".into()))]);
    assert!(decode(wrong, &focus, &CollectionBudget::default()).is_err());
    let mut changed = native_rows();
    changed[3] = replace(&changed[3], &[("observed_at", Val::Text("2020-01-01T06:00:01Z".into()))]);
    assert!(decode(changed, &focus, &CollectionBudget::default()).is_err());
    let mut missing = native_rows();
    missing.pop();
    let before = decode(missing.clone(), &focus, &CollectionBudget::default()).unwrap();
    let after = decode(missing, &focus, &CollectionBudget::default()).unwrap();
    assert!(!same_bindings(&before, &after), "missing keys never prove stable cache-key context");
}

#[tokio::test]
async fn available_sql_never_expands_beyond_the_retained_native_prefix_or_caller_payload_limit() {
    let focus = focus().await;
    let mut rows = native_rows();
    rows[1] = replace(&rows[1], &[("text_complete", Val::Int(0))]);
    let point = decode(rows, &focus, &CollectionBudget::default()).unwrap();
    assert!(matches!(
        point.entries[0].statements[0].statement,
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
    ));
    assert!(point.entries[0].statements[1].statement.is_available());

    let mut rows = native_rows();
    let batch = format!("SELECT {}field FROM dbo.orders", "field,".repeat(200));
    let bytes = (batch.encode_utf16().count() * 2) as i64;
    let mut selected = focus.clone();
    for context in &mut selected.statements {
        context.source_text_bytes = Some(Counter::new(bytes as u64));
    }
    for row in &mut rows[1..=2] {
        *row = replace(row, &[("source_text_bytes", Val::Int(bytes)), ("text_prefix", Val::Text(batch.clone()))]);
    }
    let budget = CollectionBudget { max_sql_bytes: 1024, ..CollectionBudget::default() };
    let limited = decode(rows, &selected, &budget).unwrap();
    assert!(limited.entries[0].statements.iter().all(|statement| matches!(
        statement.statement,
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
    )));
}

#[test]
fn the_source_envelope_intersects_every_changed_limit_without_replacing_caller_limits() {
    let requested = CollectionBudget {
        max_queries: 2,
        statement_timeout_ms: 100,
        total_timeout_ms: 200,
        page_rows: 1,
        max_snapshot_rows: 1,
        ..CollectionBudget::default()
    };
    let bounded = bounded_budget(&requested);
    assert_eq!(bounded.max_queries, 2);
    assert_eq!(bounded.statement_timeout_ms, 100);
    assert_eq!(bounded.total_timeout_ms, 200);
    assert_eq!(bounded.page_rows, 1);
    assert_eq!(bounded.max_snapshot_rows, 1);
    assert_eq!(bounded.page_bytes, requested.page_bytes);
    let upper = bounded_budget(&CollectionBudget::upper_limits());
    assert_eq!(upper.max_queries, MAX_QUERIES);
    assert_eq!(upper.statement_timeout_ms, 1_000);
    assert_eq!(upper.total_timeout_ms, 5_000);
    assert!(upper.validate().is_ok());
}

#[tokio::test]
async fn a_single_selected_statement_is_checked_against_its_own_selection() {
    let mut focus = focus().await;
    focus.statements.truncate(1);
    let mut rows = native_rows();
    rows.remove(2);
    let point = decode(rows, &focus, &CollectionBudget::default()).unwrap();
    assert_eq!(point.entries[0].statements[0].context.identity, focus.statements[0].identity);
}

/// The number of a plan means something else in every database.
#[tokio::test]
async fn an_entry_is_looked_up_only_in_the_database_that_named_it() {
    let read = CaptureRead::own::<CacheEntryMemory>();
    for server in Recorded::of(&read) {
        let owner = Context::read(&mut Session::new(&server), HOST, PORT).await.unwrap();
        let its_number = [("database_id", Val::Int(owner.database_id.into()))];
        let statement = cached_statements::context(&replace(&recorded_statement(), &its_number)).unwrap();
        let of = |database: culprit_model::DatabaseIdentity| CacheEntryMemoryFocus {
            context: NativeReadContext {
                target: database.into(),
                partition: owner.source_partition().unwrap(),
                observed_from: AT.into(),
                observed_until: AT.into(),
                database_writable: owner.activity.writable,
            },
            statements: vec![statement.clone()],
        };
        let ask = async |focus: CacheEntryMemoryFocus| {
            let mut io = Session::new(&server);
            let taken = take(focus, opening_of(read.limit, &server), &mut io).await;
            (taken.map(|taken| (taken.frame.entries.len(), taken.confirmed.unwrap())), io.sent())
        };
        assert_eq!(ask(of(owner.activity.database.clone())).await.0.unwrap(), (1, true), "{:?}", server.product);

        let mut another = owner.activity.database.clone();
        another.incarnation = Some("99999999-9999-9999-9999-999999999999".into());
        let (refused, sent) = ask(of(another)).await;
        assert_eq!(CollectionStop::from_error(&refused.unwrap_err()), CollectionStop::SourceChanged);
        assert!(sent <= 2, "it asked {sent} times, and only who answers was needed");
    }
}
