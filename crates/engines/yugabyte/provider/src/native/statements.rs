//! Node-native cumulative counters, separate from QPM's independently evictable cache and from SQL definitions.
use super::metadata::Metadata;
use super::*;
use culprit_model::{Error, ErrorCode};
use culprit_pgwire_host::ArrayParameter;
use culprit_protocol::{CollectionStop, StatementCounterSample};
#[cfg(test)]
use culprit_yugabyte_knowledge::statements::SOURCE;
pub(crate) use culprit_yugabyte_knowledge::statements::decode_temporary_work as temporary_work;
use culprit_yugabyte_knowledge::{
    family::statements as family,
    statement_metrics::Instruments,
    statements::{
        RELATION_COLUMNS_SQL, StatementLayout, TRUSTED_EXTENSION_FUNCTION_SQL, decode_statement_counters,
        decode_statement_definition,
    },
};
use std::collections::BTreeSet;
#[cfg(test)]
mod tests;

pub(crate) async fn columns(
    reader: &mut impl QueryRead,
    relation: &culprit_yugabyte_knowledge::family::QuotedRelation,
) -> Result<BTreeSet<String>> {
    reader
        .query_array_rows(RELATION_COLUMNS_SQL, ArrayParameter::Text(vec![relation.as_str().to_owned()]), 128)
        .await?
        .iter()
        .map(|row| text(row, "attname"))
        .collect()
}

pub(crate) struct Layout(pub(crate) StatementLayout);

impl Layout {
    pub(crate) async fn read(
        reader: &mut impl QueryRead,
        meta: &Metadata,
        profile: &culprit_model::Profile,
    ) -> Result<Self> {
        if meta.probe.statement_role.is_some() {
            return Err(Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.invalid_source")));
        }
        let schema = meta
            .probe
            .statement_schema
            .as_deref()
            .ok_or_else(|| Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")))?;
        let function =
            culprit_yugabyte_knowledge::family::QuotedRelation::qualified(profile, schema, "pg_stat_statements")?;
        let members = reader
            .query_array_rows(TRUSTED_EXTENSION_FUNCTION_SQL, ArrayParameter::Text(vec![schema.to_owned()]), 2)
            .await?;
        let [member] = members.as_slice() else {
            return Err(invalid());
        };
        if !flag(member, "trusted")? {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        let columns = columns(reader, &function).await?;
        Ok(Self(StatementLayout::from_columns(function, columns)?))
    }

    pub(crate) fn query(
        &self,
        meta: &Metadata,
        definitions: bool,
        limit: usize,
        sql_bytes: usize,
        grammar: &culprit_model::GrammarProfile,
    ) -> Result<String> {
        let instruments = Instruments { storage: meta.probe.metrics, rpc: meta.probe.rpc_metrics };
        self.0.query(
            meta.probe.oid,
            meta.probe.statement_schema.as_deref(),
            meta.probe.statement_role,
            instruments,
            definitions,
            limit,
            sql_bytes,
            grammar,
        )
    }
}

pub(crate) fn counters(row: &Row, layout: &Layout, meta: &Metadata) -> Result<StatementCounterSample> {
    let instruments = Instruments { storage: meta.probe.metrics, rpc: meta.probe.rpc_metrics };
    decode_statement_counters(row, &layout.0, &meta.node, meta.probe.oid, instruments)
}

pub(crate) fn definition(
    row: &Row,
    meta: &Metadata,
) -> Result<(culprit_model::NativeQueryIdentity, family::StatementDefinition)> {
    decode_statement_definition(row, &meta.node, meta.probe.oid)
}
