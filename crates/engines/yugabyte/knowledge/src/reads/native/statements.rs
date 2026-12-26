//! Node-native cumulative counters, separate from QPM's independently evictable cache and from SQL definitions.
use super::metadata::Metadata;
use super::*;
#[cfg(test)]
use crate::statements::SOURCE;
pub(crate) use crate::statements::decode_temporary_work as temporary_work;
use crate::{
    family::{statement_selection::Selection, statements as family},
    probe::Probe,
    statement_metrics::Instruments,
    statements::{
        RELATION_COLUMNS_SQL, StatementLayout, TRUSTED_EXTENSION_FUNCTION_SQL, decode_statement_counters,
        decode_statement_definition,
    },
};
use culprit_model::{Error, ErrorCode};
use culprit_protocol::text_query::ArrayParameter;
use culprit_protocol::{CollectionStop, StatementCounterSample};
use std::collections::BTreeSet;
#[cfg(test)]
mod tests;

pub async fn columns(
    reader: &mut impl QueryRead,
    relation: &crate::family::QuotedRelation,
) -> Result<BTreeSet<String>> {
    reader
        .query_array_rows(RELATION_COLUMNS_SQL, ArrayParameter::Text(vec![relation.as_str().to_owned()]), 128)
        .await?
        .iter()
        .map(|row| text(row, "attname"))
        .collect()
}

fn epoch(profile: &culprit_model::Profile, probe: &Probe, schema: &str) -> Result<Option<[String; 2]>> {
    probe.statement_info.then(|| family::epoch_columns(profile, schema)).transpose()
}

pub struct Layout(pub(crate) StatementLayout);

impl Layout {
    pub async fn read(reader: &mut impl QueryRead, meta: &Metadata, profile: &culprit_model::Profile) -> Result<Self> {
        if meta.probe.statement_role.is_some() {
            return Err(Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.invalid_source")));
        }
        let schema = meta
            .probe
            .statement_schema
            .as_deref()
            .ok_or_else(|| Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")))?;
        let function = crate::family::QuotedRelation::qualified(profile, schema, "pg_stat_statements")?;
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
        Ok(Self(StatementLayout::from_columns(function, columns, epoch(profile, &meta.probe, schema)?)?))
    }

    /// The layout of a server that has every column a capture can use.
    pub(crate) fn known(probe: &Probe) -> Result<Self> {
        let schema = probe.statement_schema.as_deref().ok_or_else(invalid)?;
        let profile = &culprit_yugabyte_portable::PROFILE;
        let function = crate::family::QuotedRelation::qualified(profile, schema, "pg_stat_statements")?;
        let columns = crate::statements::known_columns();
        Ok(Self(StatementLayout::from_columns(function, columns, epoch(profile, probe, schema)?)?))
    }

    /// Asks for the statements that get a place in the read. None if every one of them does.
    pub async fn selection(
        &self,
        reader: &mut impl QueryRead,
        probe: &Probe,
        listed: u32,
    ) -> Result<Option<Selection>> {
        let rows = reader.query(&self.survey(probe, listed), 1).await?;
        let [survey] = <[Row; 1]>::try_from(rows).map_err(|_| invalid())?;
        self.0.selection(&survey, listed)
    }

    pub fn survey(&self, probe: &Probe, listed: u32) -> String {
        self.0.survey_sql(probe.oid, listed)
    }

    pub fn query(
        &self,
        probe: &Probe,
        definitions: bool,
        listed: Option<&str>,
        limit: usize,
        sql_bytes: usize,
        grammar: &culprit_model::GrammarProfile,
    ) -> Result<String> {
        let instruments = Instruments { storage: probe.metrics, rpc: probe.rpc_metrics };
        self.0.query(
            probe.oid,
            probe.statement_schema.as_deref(),
            probe.statement_role,
            instruments,
            definitions,
            listed,
            limit,
            sql_bytes,
            grammar,
        )
    }
}

pub fn counters(row: &Row, layout: &Layout, meta: &Metadata) -> Result<StatementCounterSample> {
    let instruments = Instruments { storage: meta.probe.metrics, rpc: meta.probe.rpc_metrics };
    decode_statement_counters(row, &layout.0, &meta.node, meta.probe.oid, instruments)
}

pub fn definition(row: &Row, meta: &Metadata) -> Result<family::CapturedStatement> {
    decode_statement_definition(row, &meta.node, meta.probe.oid)
}
