//! What a server answers to the lists that both engines of the family read with the same statement. So neither engine has to
//! record them again.
use crate::{
    catalog::DefinitionKind,
    scripted::{Answers, row},
};
use culprit_protocol::text_query::Row;
use serde_json::{Value, json};

/// The rows of a list of settings. Each one is its name, its value and its unit.
pub fn settings(known: [(&str, &str, Option<&str>); 2]) -> Answers {
    let setting = |(name, value, unit)| {
        row(&[
            ("name", Some(name)),
            ("setting", Some(value)),
            ("unit", unit),
            ("boot_value", Some(value)),
            ("reset_value", Some(value)),
            ("source", Some("default")),
            ("reset_source", None),
            ("context", Some("user")),
            ("pending_restart", Some("f")),
        ])
    };
    Answers::default().to(["FROM pg_catalog.pg_settings WHERE name=ANY("], known.map(setting))
}

/// The rows of a list that leaves the text of each definition on the server.
pub fn definitions(kind: DefinitionKind) -> Answers {
    Answers::default().to([only_in(kind), ") native_catalog"], rows(kind))
}

/// What only the statement of this kind has.
fn only_in(kind: DefinitionKind) -> &'static str {
    match kind {
        DefinitionKind::Columns => "a.attidentity",
        DefinitionKind::ForeignKeys => "WHERE c.contype='f'",
        DefinitionKind::Checks | DefinitionKind::UnvalidatedChecks => "WHERE k.contype='c'",
        DefinitionKind::UnvalidatedConstraints => "WHERE k.contype IN ('c','f')",
        DefinitionKind::Objects => "false AS has_definition",
        DefinitionKind::Partitions => "c.relpartbound IS NOT NULL",
        DefinitionKind::Triggers => "FROM pg_catalog.pg_trigger t",
        DefinitionKind::Statistics => "FROM pg_catalog.pg_stats s",
    }
}

fn rows(kind: DefinitionKind) -> [Row; 2] {
    let of_orders = |own: Value| {
        let mut values = json!({"schema_name": "public", "table_name": "orders", "relation_oid": "17001"});
        values.as_object_mut().unwrap().extend(own.as_object().unwrap().clone());
        values
    };
    let (ids, values, has_definition) = match kind {
        DefinitionKind::Columns => (
            ["17001:1", "17001:2"],
            of_orders(json!({
                "column_name": "note", "ordinal": "1", "type_oid": "25", "type_modifier": "-1", "data_type": "text",
                "nullable": true, "identity": "", "generated": "", "collation_oid": "100", "statistics_target": "-1",
                "definition_md5": "7e716d0e702df0505fc72e2b89467910",
            })),
            true,
        ),
        DefinitionKind::ForeignKeys => (
            ["17233", "17234"],
            of_orders(json!({
                "name": "orders_customer_fkey", "ref_schema": "public", "ref_table": "customers",
                "ref_relation_oid": "17002", "column_numbers": "{2}", "ref_column_numbers": "{1}", "delete_rule": "a",
                "update_rule": "a", "match_type": "s", "validated": true, "deferrable": false, "deferred": false,
                "columns": ["customer_id"], "ref_columns": ["id"],
            })),
            false,
        ),
        DefinitionKind::Checks | DefinitionKind::UnvalidatedChecks | DefinitionKind::UnvalidatedConstraints => (
            ["17240", "17241"],
            of_orders(json!({
                "name": "orders_total_check", "constraint_type": "c", "validated": false, "no_inherit": false,
                "inheritance_count": "0", "inheritance_child": false, "column_numbers": "{3}",
                "definition_md5": "7e716d0e702df0505fc72e2b89467911",
            })),
            true,
        ),
        DefinitionKind::Objects | DefinitionKind::Partitions => (
            ["17001", "17002"],
            json!({
                "name": "orders", "schema_name": "public", "kind": "r", "owner_oid": "10", "persistence": "p",
                "access_method_oid": "2", "replica_identity": "d", "options": null, "partition_key": null,
                "partition_strategy": null, "parents": "{17000}",
            }),
            kind == DefinitionKind::Partitions,
        ),
        DefinitionKind::Triggers => (
            ["17250", "17251"],
            of_orders(json!({
                "name": "orders_audit", "function_oid": "17260", "enabled": "O", "internal": false, "type": "21",
                "deferrable": false, "deferred": false, "columns": "", "condition_md5": null,
            })),
            false,
        ),
        DefinitionKind::Statistics => (
            ["17001:1:false", "17001:2:false"],
            of_orders(json!({
                "column_name": "note", "inherited": false, "null_frac": "0.25", "average_width": "32",
                "distinct_values": "-0.5", "correlation": "0.1",
            })),
            false,
        ),
    };
    let values = values.to_string();
    ids.map(|id| {
        row(&[
            ("native_id", Some(id)),
            ("native_values", Some(&values)),
            ("definition", None),
            ("has_definition", Some(if has_definition { "t" } else { "f" })),
        ])
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{DefinitionRead, DefinitionText};

    #[test]
    fn each_definition_s_statement_finds_its_own_rows_and_its_decoder_reads_them() {
        for kind in [
            DefinitionKind::Columns,
            DefinitionKind::ForeignKeys,
            DefinitionKind::Checks,
            DefinitionKind::UnvalidatedChecks,
            DefinitionKind::UnvalidatedConstraints,
            DefinitionKind::Objects,
            DefinitionKind::Triggers,
            DefinitionKind::Partitions,
            DefinitionKind::Statistics,
        ] {
            let read = DefinitionRead::new(kind, 150_000, DefinitionText::Withheld);
            let recorded = definitions(kind);
            let rows = recorded.rows(&read.sql(10)).unwrap_or_else(|| panic!("nobody answers {kind:?}"));
            assert_eq!(rows.iter().filter(|row| read.decode(*row).is_ok()).count(), 2, "{kind:?}");
        }
    }
}
