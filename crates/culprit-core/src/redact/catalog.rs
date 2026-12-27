//! A row of the catalog without the values of a customer, in a shared scan and in a window over the archive. Each field
//! is masked or passed to `public`.

use crate::model::{IndexStat, TableStat};
use culprit_check_kit::index_filter::redact_index_stat;
use culprit_model::{
    catalog::{ColumnInfo, ForeignKey, MissingIndex},
    dialect::grammar::GrammarProfile,
    own_facts::ShareOwn,
    redact::{HiddenValues, public, redact_partition_parent, redact_table_storage_partitions},
    sql::redact_expression_for_grammar,
};

/// `statement` masks the SQL that made the table.
pub(crate) fn table(table: &mut TableStat, grammar: &GrammarProfile, statement: impl Fn(&str) -> String) {
    let TableStat { base, native } = table;
    let culprit_model::catalog::TableStat {
        schema,
        name,
        rows,
        total_bytes,
        data_bytes,
        index_bytes,
        has_primary_key,
        is_heap,
        seq_scans,
        seq_rows_read,
        index_scans,
        inserts,
        updates,
        deletes,
        dead_rows,
        modifications_since_analyze,
        last_vacuum,
        last_analyze,
        forwarded_records,
        xid_age,
        forwarded_fetches,
        storage,
        in_row_bytes,
        lob_bytes,
        overflow_bytes,
        partition_of,
        counters_since,
        counted_from,
        kind,
        definition,
        unfinished_index_operation,
    } = base;
    public((schema, name, rows, total_bytes, data_bytes, index_bytes, in_row_bytes, lob_bytes, overflow_bytes));
    public((has_primary_key, is_heap, seq_scans, seq_rows_read, index_scans, inserts, updates, deletes, dead_rows));
    public((modifications_since_analyze, last_vacuum, last_analyze, xid_age, counters_since, kind));
    public((forwarded_records, forwarded_fetches, counted_from, unfinished_index_operation));
    redact_partition_parent(partition_of, grammar);
    *definition = definition.as_deref().map(statement);
    if let Some(storage) = storage {
        // Only facts recomputed from the original tables survive, never a stored `partition_expiry`.
        redact_table_storage_partitions(storage, grammar);
    }
    if let Some(own) = native {
        own.share(grammar);
    }
}

/// `queries` are the statements that its filter is compared with.
pub(crate) fn index<'a>(
    index: &mut IndexStat,
    queries: impl Fn() -> Vec<(&'a str, &'a str)>,
    grammar: &GrammarProfile,
    hidden: &mut HiddenValues,
) {
    let IndexStat { base, native } = index;
    if let Some(own) = native {
        own.share(grammar);
    }
    redact_index_stat(base, queries, grammar, hidden);
}

pub(crate) fn column(column: &mut ColumnInfo, grammar: &GrammarProfile) {
    let ColumnInfo { schema, table, name, data_type, nullable, default, generated, ordinal } = column;
    public((schema, table, name, data_type, nullable, generated, ordinal));
    *default = default.as_deref().map(|expr| redact_expression_for_grammar(expr, grammar));
}

pub(crate) fn foreign_key(key: &mut ForeignKey) {
    let ForeignKey { name, schema, table, columns, ref_schema, ref_table, ref_columns, delete_rule } = key;
    public((name, schema, table, columns, ref_schema, ref_table, ref_columns, delete_rule));
}

pub(crate) fn missing_index(missing: &mut MissingIndex) {
    let MissingIndex {
        schema,
        table,
        equality,
        inequality,
        include,
        seeks,
        scans,
        avg_query_cost,
        avg_impact_pct,
        last_used,
        query_hashes,
    } = missing;
    public((table, equality, inequality, include, seeks, scans, avg_query_cost, avg_impact_pct));
    public((schema, last_used, query_hashes));
}
