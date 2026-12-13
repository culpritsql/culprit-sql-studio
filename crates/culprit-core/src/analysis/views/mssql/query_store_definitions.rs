//! Authenticate the original capture and each canonical row before binding a Query Store statement.
use crate::telemetry::*;
use culprit_model::{Error, Result, locate_error};
use culprit_model::{
    error_detail::CollectionStop,
    identity::{NativePlanIdentity, NativeQueryIdentity},
    runtime_measurement::NativeMeasurementKey,
};
use culprit_mssql::query_store::{
    definitions::binding::{DefinitionIndex, DefinitionRow, StatementScope},
    identity::{query_store_query_identity_is_complete, runtime_query_reference},
};
use culprit_protocol::query_definitions::{NativeDefinitionIdentity, QueryDefinition};
use culprit_protocol::{DiagnosticEvidenceRef, NativeReadContext, TelemetryStream};

pub struct QueryStoreDefinitionRecord<'a> {
    pub reference: DiagnosticEvidenceRef,
    pub definition: &'a QueryDefinition,
}

#[derive(Clone, Copy)]
pub struct QueryStoreDefinitionEvidence<'a> {
    pub source: &'a CollectionDescription,
    /// The caller authenticates this original parent; analysis checks only its structural bindings.
    pub read: &'a CapturedReadRef,
    pub rows: &'a [QueryStoreDefinitionRecord<'a>],
    pub selected_rows: u32,
    pub read_complete: bool,
}

impl<'a> QueryStoreDefinitionEvidence<'a> {
    pub(super) fn for_compiler(self, context: Option<&NativeReadContext>) -> Result<DefinitionIndex<'a>> {
        self.bind(StatementScope::Compiler(context))
    }

    pub(super) fn for_history(
        self,
        source: &CollectionDescription,
        read: &CapturedReadRef,
    ) -> Result<DefinitionIndex<'a>> {
        validate_history(source)?;
        read.validate_source(source)?;
        let same_capture = read.capture == self.read.capture;
        if same_capture
            && (read.manifest_sha256 != self.read.manifest_sha256
                || read.source_sha256 != self.read.source_sha256
                || source != self.source)
        {
            return Err(locate_error!(invalid()));
        }
        self.bind(StatementScope::History { target: &source.target, partition: &source.partition, same_capture })
    }

    fn bind(self, original: StatementScope<'_>) -> Result<DefinitionIndex<'a>> {
        validate_history(self.source)?;
        let receipt = self.read.bind(self.source)?;
        if self.read.streams.len() != 1
            || self.read.captured_rows(TelemetryStream::QueryDefinitions) != Some(self.selected_rows)
        {
            return Err(locate_error!(invalid()));
        }
        let rows = self.rows.iter().map(|row| {
            let definition = row.definition;
            let native = TelemetryRecord::QueryDefinition(definition.clone());
            if !native.is_valid()
                || definition.identity.definition_id(self.source).map_err(|_| locate_error!(invalid()))?
                    != definition.id
            {
                return Err(locate_error!(invalid()));
            }
            receipt.validate_canonical_record(
                &CapturedRecordReference::Diagnostic { reference: Box::new(row.reference.clone()) },
                &native,
            )?;
            Ok(DefinitionRow {
                reference: &row.reference,
                identity: &definition.identity,
                id: &definition.id,
                sql: &definition.sql,
                origin: definition.origin,
                monitoring_template_id: definition.monitoring_template_id.as_deref(),
            })
        });
        DefinitionIndex::bind(
            original,
            &self.source.target,
            &self.source.partition,
            self.selected_rows,
            self.read_complete,
            rows,
        )
    }
}

fn validate_history(source: &CollectionDescription) -> Result<()> {
    source.captured_range().map_err(|_| locate_error!(invalid()))?;
    if !source.is_partition_qualified() || source.query_history().is_none_or(|history| !history.is_valid()) {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}
fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

/// This checks internal native-reference consistency after the caller validated the original runtime receipt.
/// It does not authenticate a source or synthesize an identity from SQL, hashes or a plan number.
pub(crate) fn runtime_query_identity(
    source: &CollectionDescription,
    key: &NativeMeasurementKey,
) -> Result<Option<NativeQueryIdentity>> {
    let Some(identity) = runtime_query_reference(key)? else { return Ok(None) };
    if key
        .references
        .query
        .as_ref()
        .and_then(|reference| reference.definition_id.as_ref())
        .is_some_and(|actual| !identity.definition_id(source).is_ok_and(|expected| &expected == actual))
    {
        return Err(locate_error!(invalid()));
    }
    if let Some(plan) = &key.references.plan {
        let original = NativePlanIdentity {
            plan_id: plan.native.id.clone(),
            query: identity.clone(),
            qualifiers: plan.native.qualifiers.clone(),
        };
        if plan
            .definition_id
            .as_ref()
            .is_some_and(|actual| !original.definition_id(source).is_ok_and(|expected| &expected == actual))
        {
            return Err(locate_error!(invalid()));
        }
    }
    Ok(query_store_query_identity_is_complete(&identity).then_some(identity))
}

#[cfg(test)]
mod tests;
