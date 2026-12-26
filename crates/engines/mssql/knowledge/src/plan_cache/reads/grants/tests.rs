use super::fixture::{layout, layout_row, row};
use super::*;
use crate::row::{Val, replace};
use crate::session::scripted::FakeRead;
use culprit_model::Counter;
use culprit_model::plan::DefinitionPayload;
use culprit_model::workload::StatementOrigin;

fn fact(values: &[(&str, Val)]) -> StatementGrantStatistics {
    decode(&replace(&row(), values), &layout()).unwrap()
}

#[tokio::test]
async fn unavailable_columns_require_visibility_before_being_called_not_applicable() {
    let mut hidden = FakeRead::new(vec![Ok(vec![layout_row(false, &[])])]);
    let error = Layout::read(&mut hidden).await.err().unwrap();
    assert_eq!(error.code, culprit_model::ErrorCode::PermissionDenied);
    assert!(error.hint.unwrap().contains("VIEW DEFINITION"));
    let mut absent = FakeRead::new(vec![Ok(vec![layout_row(true, &[])])]);
    assert!(Layout::read(&mut absent).await.unwrap().is_none());
    let mut subset = FakeRead::new(vec![Ok(vec![layout_row(true, &["total_grant_kb"])])]);
    let subset = Layout::read(&mut subset).await.unwrap().unwrap();
    assert!(subset.has("total_grant_kb"));
    assert!(!subset.has("total_used_grant_kb"));
    assert!(select_sql(&subset, 0).contains("CAST(NULL AS bigint) AS last_grant_kb"));
}

#[test]
fn native_grants_preserve_ticks_exact_bigints_offsets_and_unknown_columns() {
    let native = fact(&[("total_grant_kb", Val::Int(9_007_199_254_740_993)), ("last_used_grant_kb", Val::Null)]);
    assert_eq!(native.total_grant_kibibytes, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(native.context.identity.created_without_offset, "2020-01-01T10:00:00.0030000");
    assert_eq!(native.last_execution_without_offset.as_deref(), Some("2020-01-01T10:01:00.0070000"));
    assert_eq!(native.context.identity.statement_end_bytes, -1);
    assert_eq!(native.last_used_kibibytes, None);
    assert_eq!(native.reset, culprit_model::ResetMarker::Unknown);
    let mut recompiled = native.clone();
    recompiled.context.identity.plan_generation = "2".into();
    assert_ne!(
        native.context.identity.row_name().unwrap().into_text(),
        recompiled.context.identity.row_name().unwrap().into_text()
    );
    for values in [
        vec![("total_grant_kb", Val::Int(-1))],
        vec![("execution_count", Val::Float(2.0))],
        vec![("plan_handle", Val::Null)],
        vec![("statement_end_offset", Val::Int(-2))],
    ] {
        assert!(decode(&replace(&row(), &values), &layout()).is_err());
    }
    let exported = serde_json::to_string(&native).unwrap();
    assert!(exported.contains("SELECT"), "only the complete original statement is retained after SQL redaction");
    assert!(native.statement.is_valid());
}

#[test]
fn truncated_native_text_preserves_completed_monitoring_markers_without_classifying_unknowns_as_application() {
    let template = "a".repeat(64);
    let prefix = format!("SELECT /* culprit */ /* culprit:monitor */ /* culprit:template:{template} */ N'unfinished");
    let own = fact(&[("text_prefix", Val::Text(prefix)), ("text_complete", Val::Int(0))]);
    assert_eq!(own.context.origin, StatementOrigin::CulpritMonitoring);
    assert_eq!(own.context.monitoring_template_id.as_deref(), Some(template.as_str()));
    for prefix in [
        "SELECT N'/* culprit */' AS x, N'cut",
        "SELECT [/* culprit */] FROM [cut",
        "SELECT /* outside /* culprit */",
        "SELECT 1 -- /* culprit */",
    ] {
        let unknown = fact(&[("text_prefix", Val::Text(prefix.into())), ("text_complete", Val::Int(0))]);
        assert_eq!(unknown.context.origin, StatementOrigin::Unknown, "{prefix}");
    }
    assert_eq!(
        fact(&[("text_prefix", Val::Null), ("engine_internal", Val::Int(1))]).context.origin,
        StatementOrigin::EngineInternal
    );
}

#[test]
fn complete_native_prefix_supplies_only_its_exact_statement_and_redacts_private_values() {
    let first = "SELECT N'😀'; ";
    let selected = "SELECT 9264 AS customer_id, N'grant-private-literal' AS note";
    let batch = format!("{first}{selected}; SELECT 999 AS unrelated");
    let start = first.encode_utf16().count() * 2;
    let end = start + (selected.encode_utf16().count() - 1) * 2;
    let native = fact(&[
        ("text_prefix", Val::Text(batch.clone())),
        ("source_text_bytes", Val::Int(batch.encode_utf16().count() as i64 * 2)),
        ("statement_start_offset", Val::Int(start as i64)),
        ("statement_end_offset", Val::Int(end as i64)),
    ]);
    let DefinitionPayload::Available { text, .. } = &native.statement else { panic!("original complete statement") };
    assert!(text.contains("customer_id") && text.contains("note"));
    assert!(!text.contains("9264") && !text.contains("grant-private-literal"));
    assert!(!text.contains("😀") && !text.contains("unrelated"));
    assert_eq!(native.context.identity.statement_start_bytes as usize, start);
    assert_eq!(native.context.identity.statement_end_bytes as usize, end);
}

#[test]
fn missing_truncated_and_inconsistent_prefixes_withhold_sql_without_erasing_positive_grant_rows() {
    for fields in [
        vec![("text_prefix", Val::Null)],
        vec![("text_complete", Val::Int(0))],
        vec![("source_text_bytes", Val::Int(1000))],
        vec![("statement_start_offset", Val::Int(1000))],
        vec![("statement_end_offset", Val::Int(1000))],
    ] {
        let native = fact(&fields);
        assert!(!native.statement.is_available());
        assert_eq!(native.total_grant_kibibytes, Some(Counter::new(20)));
        assert_eq!(native.executions, Some(Counter::new(2)));
    }
}

#[tokio::test]
async fn selected_workload_reads_zero_grants_through_the_same_native_decoder_and_parameterizes_hashes() {
    let mut reader = FakeRead::new(vec![
        Ok(vec![layout_row(true, &COLUMNS)]),
        Ok(vec![replace(&row(), &[("total_grant_kb", Val::Int(0)), ("total_used_grant_kb", Val::Int(0))])]),
    ]);
    let selected = vec!["0x0123456789ABCDEF".to_string()];
    let observations = application(&mut reader, &selected).await.unwrap().unwrap().entries;
    assert_eq!(observations[0].total_grant_kibibytes, Some(Counter::new(0)));
    assert_eq!(observations[0].total_used_kibibytes, Some(Counter::new(0)));
    assert!(!reader.calls[1].sql.contains(&selected[0]));
    assert!(!reader.calls[1].sql.contains("total_grant_kb>0"));
    assert!(reader.calls[1].sql.contains(crate::plan_cache::reads::cached_statements::DATABASE_PREDICATE));
    assert!(!reader.calls[1].sql.contains("NOT LIKE"));
    assert_eq!(reader.calls[1].parameters.len(), 2);
    assert!(bind_hashes(&mut vec![], ["0x0);DROP TABLE x;--"].into_iter()).is_err());
    assert!(bind_hashes(&mut vec![], std::iter::repeat_n(selected[0].as_str(), MAX_HASH_SELECTORS + 1)).is_err());
}

#[tokio::test]
async fn an_entry_without_one_grant_stays_and_one_without_its_executions_is_left_out() {
    let entry = |generation, column, value| {
        replace(&row(), &[("plan_generation_num", Val::Int(generation)), (column, Val::Int(value))])
    };
    let mut reader = FakeRead::new(vec![
        Ok(vec![layout_row(true, &COLUMNS)]),
        Ok(vec![entry(1, "execution_count", 2), entry(2, "max_grant_kb", -1), entry(3, "execution_count", -1)]),
    ]);
    let read = application(&mut reader, &["0x0123456789ABCDEF".to_string()]).await.unwrap().unwrap();
    assert_eq!(read.entries.len(), 2);
    assert!(read.entries[0].max_grant_kibibytes.is_some() && read.entries[1].max_grant_kibibytes.is_none());
    let gaps = read.unread_counts.iter().map(|gap| (gap.column.as_str(), gap.rows_left_out)).collect::<Vec<_>>();
    assert_eq!(gaps, [("max_grant_kb", false), ("execution_count", true)]);
}

#[tokio::test]
async fn selected_workload_batches_hashes_without_losing_the_tail_or_double_counting_case_variants() {
    let mut hashes = (0..201).map(|n| format!("0x{n:016X}")).collect::<Vec<_>>();
    hashes.extend(["0x00000000000000c8".into(), "0x00000000000000C8".into()]);
    let first = replace(&row(), &[("query_hash", Val::Text(hashes[0].clone()))]);
    let last = replace(&row(), &[("query_hash", Val::Text(hashes[200].clone())), ("plan_generation_num", Val::Int(2))]);
    let mut reader = FakeRead::new(vec![Ok(vec![layout_row(true, &COLUMNS)]), Ok(vec![first]), Ok(vec![last])]);
    let result = application(&mut reader, &hashes).await.unwrap().unwrap().entries;
    assert_eq!(result.len(), 2);
    assert!(result.iter().any(|grant| grant.context.query_hash.as_deref() == Some(hashes[200].as_str())));
    assert_eq!(reader.calls.len(), 3);
    assert_eq!(reader.calls[1].parameters.len(), MAX_HASH_SELECTORS + 1);
    let [SqlParameter::Integer(_), SqlParameter::Binary8(hash)] = reader.calls[2].parameters.as_slice() else {
        panic!("one remaining hash")
    };
    assert_eq!(u64::from_be_bytes(*hash), 200);
    assert!(reader.calls[2].sql.contains("qs.query_hash IN (CONVERT(binary(8),@P2))"));
}

#[test]
fn zero_native_handles_keep_unqualified_grant_counters_unknown() {
    let native = fact(&[("plan_handle", Val::Bytes(vec![0; 64]))]);
    assert!(native.executions.is_none());
    assert!(native.total_grant_kibibytes.is_none() && native.total_used_kibibytes.is_none());
    assert!(!native.statement.is_available());
}

#[tokio::test]
async fn partial_native_column_support_remains_readable_for_selected_hashes_without_cache_ranking() {
    let subset = ["last_grant_kb"];
    let mut selected = FakeRead::new(vec![
        Ok(vec![layout_row(true, &subset)]),
        Ok(vec![replace(
            &row(),
            &[
                ("total_grant_kb", Val::Null),
                ("total_used_grant_kb", Val::Null),
                ("last_used_grant_kb", Val::Null),
                ("min_grant_kb", Val::Null),
                ("min_used_grant_kb", Val::Null),
                ("max_grant_kb", Val::Null),
                ("max_used_grant_kb", Val::Null),
            ],
        )]),
    ]);
    let hashes = vec!["0x0123456789ABCDEF".into()];
    let rows = application(&mut selected, &hashes).await.unwrap().unwrap().entries;
    assert_eq!(rows[0].last_grant_kibibytes, Some(Counter::new(12)));
    assert_eq!(rows[0].total_grant_kibibytes, None);
    assert_eq!(selected.calls.len(), 2);
    assert!(selected.calls.iter().all(|call| !call.sql.contains("GROUP BY") && !call.sql.contains("ORDER BY")));
}

#[tokio::test]
async fn selected_native_totals_need_no_cache_aggregate_or_ranking() {
    let columns = ["total_grant_kb", "total_used_grant_kb"];
    let native = replace(
        &row(),
        &[
            ("last_grant_kb", Val::Null),
            ("last_used_grant_kb", Val::Null),
            ("min_grant_kb", Val::Null),
            ("min_used_grant_kb", Val::Null),
            ("max_grant_kb", Val::Null),
            ("max_used_grant_kb", Val::Null),
        ],
    );
    let mut selected = FakeRead::new(vec![Ok(vec![layout_row(true, &columns)]), Ok(vec![native])]);
    let hashes = vec!["0x0123456789ABCDEF".into()];
    let rows = application(&mut selected, &hashes).await.unwrap().unwrap().entries;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].total_grant_kibibytes, Some(Counter::new(20)));
    assert_eq!(rows[0].total_used_kibibytes, Some(Counter::new(10)));
    assert_eq!(rows[0].max_grant_kibibytes, None);
    assert_eq!(selected.calls.len(), 2);
    assert!(selected.calls[1].sql.contains("CAST(NULL AS bigint) AS max_grant_kb"));
    assert!(!selected.calls[1].sql.contains("GROUP BY") && !selected.calls[1].sql.contains("ORDER BY"));
}
