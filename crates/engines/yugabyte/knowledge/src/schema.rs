//! Preserve the observed hash prefix, range order and physical table options in reconstructed YSQL.
use crate::catalog_scan::{DocdbIndex, DocdbTable};
use culprit_model::{
    AdviceIdentifierQuote::Strict,
    AdviceSql, AdviceSqlBuilder, TextSpec,
    catalog::{CatalogDdl, IndexStat, PrimaryKeyDdl, TableDdlSource},
    dialect::strip_asc_desc,
    message,
};
use culprit_yugabyte_portable::advice_fragments::{self as frag, family as fam};

pub fn table_ddl_source(
    storage: Option<&DocdbTable>,
    primary_key: Option<(&IndexStat, Option<&DocdbIndex>)>,
) -> TableDdlSource {
    let Some(table) = storage else {
        return TableDdlSource::CapturedOnly(message!("ui.schema_model.docdb_missing"));
    };
    TableDdlSource::Catalog(CatalogDdl {
        missing_generated: TextSpec {
            key: culprit_model::catalog_key!("ui.schema_model.generated_missing"),
            args: &[],
        },
        primary_key: match primary_key {
            Some((index, sharding)) => key_definition(table, index, sharding),
            None => PrimaryKeyDdl::Columns,
        },
        suffix: Some(storage_clause(table)),
        leading_note: Some(message!("ui.schema_model.logical_ysql")),
        captured_indexes_only: false,
    })
}

fn storage_clause(table: &DocdbTable) -> AdviceSql {
    let mut clause = AdviceSql::builder();
    clause
        .fragment(frag::WITH_COLOCATION_OPEN)
        .fragment(if table.colocated { frag::TRUE } else { frag::FALSE })
        .fragment(fam::CLOSE_PAREN);
    if !table.colocated
        && table.hash_key_columns.is_some_and(|count| count > 0)
        && let Some(tablets) = table.tablets.filter(|count| *count > 1)
    {
        clause.fragment(frag::SPLIT_INTO).number(i64::from(tablets)).fragment(frag::TABLETS);
    }
    clause.build()
}

fn key_definition(table: &DocdbTable, index: &IndexStat, sharding: Option<&DocdbIndex>) -> PrimaryKeyDdl {
    let Some(sharding) = sharding.filter(|facts| facts.matches_primary_key(table, index)) else {
        return PrimaryKeyDdl::Unavailable(message!("ui.schema_model.primary_key_sharding_missing"));
    };
    let hash = &sharding.hash_columns;
    let mut key = AdviceSql::builder();
    hash_prefix(&mut key, hash);
    for (position, column) in index.columns.iter().enumerate().skip(hash.len()) {
        if position != 0 {
            key.fragment(fam::COMMA_SPACE);
        }
        let (name, descending) = strip_asc_desc(column);
        key.schema_object(name, Strict).fragment(if descending { fam::DESC } else { frag::ASC });
    }
    PrimaryKeyDdl::Native(key.build())
}

impl DocdbIndex {
    /// The table and its primary index share one DocDB storage record. Leading column positions
    /// preserve quoted identifiers, including names that differ only by case.
    fn matches_primary_key(&self, table: &DocdbTable, index: &IndexStat) -> bool {
        index.is_primary_key
            && !index.columns.is_empty()
            && table.hash_key_columns.is_some_and(|count| count as usize == self.hash_columns.len())
            && self.hash_columns.len() <= index.columns.len()
            && self.hash_columns.iter().zip(&index.columns).all(|(hash, column)| hash == strip_asc_desc(column).0)
            && table.tablets.zip(self.tablets).is_none_or(|(table, index)| table == index)
    }
}

fn hash_prefix(key: &mut AdviceSqlBuilder, columns: &[String]) {
    match columns {
        [] => {}
        [single] => {
            key.schema_object(single, Strict).fragment(frag::HASH);
        }
        group => {
            key.fragment(fam::OPEN_PAREN);
            for (position, column) in group.iter().enumerate() {
                if position != 0 {
                    key.fragment(fam::COMMA_SPACE);
                }
                key.schema_object(column, Strict);
            }
            key.fragment(frag::CLOSE_PAREN_HASH);
        }
    }
}
