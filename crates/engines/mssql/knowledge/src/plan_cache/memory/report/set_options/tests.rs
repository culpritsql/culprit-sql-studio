use super::super::{CacheEntryMemoryRow, explain};
use super::select;
use crate::plan_cache::{
    memory::{CacheEntryStatement, CacheKeyAttribute, MssqlCacheEntryMemory},
    runtime::{CachedStatementContext, CachedStatementIdentity},
};
use culprit_model::Counter;
use culprit_model::{
    DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    plan::{DefinitionPayload, PayloadUnavailable},
    t,
    workload::StatementOrigin,
};
use culprit_mssql_portable::reports::statements::Twins;
use culprit_protocol::{NativeReadContext, SourcePartition};

fn context() -> NativeReadContext {
    NativeReadContext {
        target: DatabaseIdentity::server(crate::ID, "shop", "fixture.invalid", 1433, None).into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: crate::ID,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("fixture-machine"),
                native: NativeIdentity::new("fixture-instance"),
            }),
            epoch: Some("fixture-epoch".into()),
        },
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        database_writable: Some(true),
    }
}

struct Row {
    key: String,
    entry: MssqlCacheEntryMemory,
}

fn entry(plan: &str, options: Option<&str>) -> MssqlCacheEntryMemory {
    let statement = CachedStatementContext {
        identity: CachedStatementIdentity {
            twin: 0,
            plan_handle: plan.into(),
            sql_handle: "0x0304".into(),
            statement_start_bytes: 0,
            statement_end_bytes: 14,
            created_without_offset: "2020-01-01T10:00:00.003".into(),
            plan_generation: "1".into(),
        },
        database_id: 7,
        query_hash: Some("0x0123456789ABCDEF".into()),
        origin: StatementOrigin::Application,
        monitoring_template_id: None,
        source_text_bytes: Some(Counter::new(34)),
        source_text_complete: true,
    };
    let mut second = statement.clone();
    second.identity.statement_start_bytes = 18;
    second.identity.statement_end_bytes = -1;
    let grammar = culprit_mssql_portable::PROFILE.grammar();
    MssqlCacheEntryMemory {
        observed_at: context().observed_from,
        plan_handle: plan.into(),
        sql_handle: "0x0304".into(),
        size_bytes: Counter::new(9_007_199_254_740_993),
        cache_object_type: "Compiled Plan".into(),
        object_type: "Proc".into(),
        lookup_count: Counter::new(1),
        reference_count: Counter::new(2),
        cache_keys: vec![CacheKeyAttribute {
            name: "set_options".into(),
            native_type: Some("int".into()),
            value: options.map(Into::into),
        }],
        statements: vec![
            CacheEntryStatement {
                context: statement,
                statement: DefinitionPayload::sql_with_grammar("SELECT 1", grammar),
            },
            CacheEntryStatement {
                context: second,
                statement: DefinitionPayload::sql_with_grammar("SELECT 2", grammar),
            },
        ],
    }
}

fn explain_rows(rows: &[&Row]) -> culprit_model::Result<super::super::CacheEntryMemoryReport> {
    let wrapped = rows
        .iter()
        .map(|row| CacheEntryMemoryRow { source: "selected-cache-memory", key: &row.key, entry: &row.entry })
        .collect::<Vec<_>>();
    explain(&context(), &wrapped, None)
}

/// Two entries of one read. Without their handles they look the same, so the reader numbers their statements.
fn read(left: Option<&str>, right: Option<&str>) -> (Row, Row) {
    let mut twins = Twins::default();
    let mut row = |plan, options| {
        let mut entry = entry(plan, options);
        for statement in &mut entry.statements {
            twins.number(&mut statement.context.identity).unwrap();
        }
        Row { key: entry.key().unwrap(), entry }
    };
    (row("0x0102", left), row("0x0506", right))
}

fn pair(left: u32, right: u32) -> (Row, Row) {
    read(Some(&left.to_string()), Some(&right.to_string()))
}

fn assert_generic(left: &Row, right: &Row) {
    let report = explain_rows(&[left, right]).unwrap();
    assert_eq!(report.entries.len(), 2);
    assert_eq!(report.context_differences.len(), 1);
    let difference = &report.context_differences[0];
    assert_eq!(
        difference.explanation,
        t!("view.cache_entry_memory.context.difference", attributes = difference.attributes.join(", "))
    );
    assert_eq!(difference.investigation, t!("view.cache_entry_memory.context.investigation"));
}

#[test]
fn every_documented_boolean_uses_native_plan_attribute_bits_and_exact_direction() {
    for (mask, option) in [
        (1, "ANSI_PADDING"),
        (4, "FORCEPLAN"),
        (8, "CONCAT_NULL_YIELDS_NULL"),
        (16, "ANSI_WARNINGS"),
        (32, "ANSI_NULLS"),
        (64, "QUOTED_IDENTIFIER"),
        (128, "ANSI_NULL_DFLT_ON"),
        (256, "ANSI_NULL_DFLT_OFF"),
        (4096, "ARITH_ABORT"),
        (8192, "NUMERIC_ROUNDABORT"),
    ] {
        let (left, mut right) = pair(0, mask);
        right.entry.size_bytes = Counter::new(131_072);
        let (explanation, investigation) = select(&left.entry, &right.entry).unwrap().render([1, 2]);
        assert_eq!(
            explanation,
            t!(
                "view.cache_entry_memory.context.set_options",
                options = t!("view.cache_entry_memory.context.set_option_off_on", option = option),
                left = "1",
                right = "2",
                left_bytes = "9007199254740993",
                right_bytes = "131072"
            )
        );
        assert_eq!(investigation, t!("view.cache_entry_memory.context.set_options_investigation"));
        let (explanation, _) = select(&right.entry, &left.entry).unwrap().render([1, 2]);
        assert_eq!(
            explanation,
            t!(
                "view.cache_entry_memory.context.set_options",
                options = t!("view.cache_entry_memory.context.set_option_on_off", option = option),
                left = "1",
                right = "2",
                left_bytes = "131072",
                right_bytes = "9007199254740993"
            )
        );
    }
}

#[test]
fn all_named_options_name_the_two_entries_once_and_never_by_their_handles() {
    let (mut left, mut right) = pair(0, 1 | 4 | 8 | 16 | 32 | 64 | 128 | 256 | 4096 | 8192);
    let handles = ["01", "02"].map(|byte| format!("0x{}", byte.repeat(64)));
    let [of_left, of_right] = handles.each_ref().map(|handle| handle.as_str().into());
    (left.entry.plan_handle, right.entry.plan_handle) = (of_left, of_right);
    let (explanation, _) = select(&left.entry, &right.entry).unwrap().render([1, 2]);
    assert_eq!(explanation.matches("Entries 1 and 2").count(), 1);
    assert!(handles.iter().all(|handle| !explanation.contains(handle)), "{explanation}");
    for option in [
        "ANSI_PADDING",
        "FORCEPLAN",
        "CONCAT_NULL_YIELDS_NULL",
        "ANSI_WARNINGS",
        "ANSI_NULLS",
        "QUOTED_IDENTIFIER",
        "ANSI_NULL_DFLT_ON",
        "ANSI_NULL_DFLT_OFF",
        "ARITH_ABORT",
        "NUMERIC_ROUNDABORT",
    ] {
        assert!(explanation.contains(option), "{option}");
    }
    assert!(explanation.chars().count() < 1024, "all original pair facts fit one brief field");
}

#[test]
fn named_options_keep_pair_links_and_one_exact_whole_footprint_per_multi_statement_object() {
    let (mut left, mut right) = pair(2, 2 | 1 | 4096);
    for row in [&mut left, &mut right] {
        row.entry.cache_keys.push(CacheKeyAttribute {
            name: "user_id".into(),
            native_type: Some("int".into()),
            value: Some("1".into()),
        });
    }
    right.entry.size_bytes = Counter::new(131_072);
    let report = explain_rows(&[&right, &left]).unwrap();
    assert_eq!(report.entries.len(), 2);
    assert_eq!(report.context_differences.len(), 1);
    let difference = &report.context_differences[0];
    assert_eq!(difference.attributes, ["set_options"]);
    let rows = [&left, &right];
    let expected_left = rows.iter().find(|row| row.key == difference.left_observation_key).unwrap();
    let expected_right = rows.iter().find(|row| row.key == difference.right_observation_key).unwrap();
    let (explanation, investigation) = select(&expected_left.entry, &expected_right.entry).unwrap().render([1, 2]);
    assert_eq!(difference.explanation, explanation);
    assert_eq!(difference.investigation, investigation);
    for (row, bytes) in [(&left, "9007199254740993"), (&right, "131072")] {
        let rendered = report.entries.iter().find(|rendered| rendered.observation_key == row.key).unwrap();
        let metrics = rendered
            .metrics
            .iter()
            .filter(|metric| metric.is("view.cache_entry_memory.metric.bytes"))
            .collect::<Vec<_>>();
        assert_eq!(metrics.len(), 1);
        assert_eq!(metrics[0].text.as_deref(), Some(bytes));
        assert_eq!(
            rendered
                .metrics
                .iter()
                .find(|metric| metric.is("view.cache_entry_memory.metric.lookups"))
                .unwrap()
                .text
                .as_deref(),
            Some("1")
        );
    }
    assert!(report.limitations.contains(&t!("view.cache_entry_memory.limit.memory")));
    assert!(report.limitations.contains(&t!("view.cache_entry_memory.limit.lookups")));
    assert!(report.limitations.contains(&t!("view.cache_entry_memory.limit.continuity")));
}

#[test]
fn changed_non_setting_or_unknown_bits_keep_the_entire_ordinary_context_explanation() {
    for flag in [2, 512, 1024, 2048, 16384, 32768, 65536, 131072, 262144, 1 << 20] {
        let (left, right) = pair(0, flag | 4096);
        assert_generic(&left, &right);
    }
}

#[test]
fn unknown_non_integer_negative_and_overflow_masks_never_become_setting_advice() {
    for value in ["-1", "2147483648", "invalid", "4096.0"] {
        let (left, right) = read(Some("0"), Some(value));
        assert_generic(&left, &right);
    }
    for kind in ["bigint", "varchar", "INT"] {
        let (left, mut right) = pair(0, 4096);
        right.entry.cache_keys[0].native_type = Some(kind.into());
        assert_generic(&left, &right);
    }
    let (left, unknown) = read(Some("0"), None);
    let report = explain_rows(&[&left, &unknown]).unwrap();
    assert!(report.context_differences.is_empty());
    assert!(report.limitations.contains(&t!("view.cache_entry_memory.limit.keys")));
}

#[test]
fn missing_key_rosters_and_other_changed_contexts_keep_generic_advice() {
    for case in ["missing", "changed", "unknown"] {
        let (mut left, mut right) = pair(0, 4096);
        left.entry.cache_keys.push(CacheKeyAttribute {
            name: "user_id".into(),
            native_type: Some("int".into()),
            value: Some("1".into()),
        });
        if case != "missing" {
            right.entry.cache_keys.push(CacheKeyAttribute {
                name: "user_id".into(),
                native_type: Some("int".into()),
                value: (case != "unknown").then(|| "2".into()),
            });
        }
        if case == "unknown" {
            assert!(explain_rows(&[&left, &right]).unwrap().context_differences.is_empty());
        } else {
            assert_generic(&left, &right);
        }
    }
}

#[test]
fn missing_changed_or_ambiguous_original_bodies_never_acquire_named_options() {
    let grammar = culprit_mssql_portable::PROFILE.grammar();
    for case in ["restricted", "not-collected", "changed", "ambiguous", "native-bytes"] {
        let (left, mut right) = pair(0, 4096);
        for statement in &mut right.entry.statements {
            statement.statement = match case {
                "restricted" => DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted },
                "not-collected" => DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
                "changed" | "ambiguous" => DefinitionPayload::sql_with_grammar("SELECT other_column", grammar),
                _ => statement.statement.clone(),
            };
            if case == "native-bytes" {
                statement.context.source_text_bytes = Some(Counter::new(36));
            }
        }
        if case == "ambiguous" {
            right.entry.statements.truncate(1);
            right.entry.statements[0].statement = DefinitionPayload::sql_with_grammar("SELECT 1", grammar);
            let mut duplicate = right.entry.statements[0].clone();
            duplicate.context.identity.plan_generation = "2".into();
            right.entry.statements.push(duplicate);
        }
        assert_generic(&left, &right);
    }
}

#[test]
fn native_sql_database_and_byte_ranges_cannot_be_repaired_by_equal_redacted_text_or_hashes() {
    for case in ["sql-handle", "database", "range"] {
        let (left, mut right) = pair(0, 4096);
        if case == "sql-handle" {
            right.entry.sql_handle = "0x0708".into();
        }
        for statement in &mut right.entry.statements {
            match case {
                "sql-handle" => statement.context.identity.sql_handle = "0x0708".into(),
                "database" => statement.context.database_id = 8,
                _ => {
                    statement.context.identity.statement_start_bytes += 2;
                    if statement.context.identity.statement_end_bytes >= 0 {
                        statement.context.identity.statement_end_bytes += 2;
                    }
                }
            }
        }
        right.key = right.entry.key().unwrap();
        assert!(explain_rows(&[&left, &right]).unwrap().context_differences.is_empty(), "{case}");
    }
}

#[test]
fn identical_set_masks_and_stubs_preserve_variant_and_single_lookup_context_without_a_diagnosis() {
    let (left, right) = pair(4097, 4097);
    let report = explain_rows(&[&left, &right]).unwrap();
    assert_eq!(report.entries.len(), 2);
    assert!(report.context_differences.is_empty());
    let (left, mut stub) = pair(4097, 1);
    stub.entry.cache_object_type = "Compiled Plan Stub".into();
    assert_generic(&left, &stub);
    let report = explain_rows(&[&stub]).unwrap();
    assert!(report.entries[0].explanation.starts_with(&t!("view.cache_entry_memory.entry.stub")));
    assert!(report.limitations.contains(&t!("view.cache_entry_memory.limit.lookups")));
}

mod replay;
