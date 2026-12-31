//! SQL Server cached and retained definitions and their original content bindings.

use crate::{
    plan_cache::runtime::CachedStatementContext,
    reads::{MaskedText, ReadRow, Shared, Texts},
    request_work::original::redact_showplan_payload,
};
use culprit_model::{
    Counter, MeasurementScope, OriginalDigest, Result,
    plan::{DefinitionPayload, PayloadUnavailable},
    valid_digest,
};
use culprit_mssql_portable::reports::statements::RowName;
use culprit_protocol::{CollectionStop, DefinitionContentKind};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod binding;
mod module_parameters;
mod parameter_context;
mod relational_input;
pub mod scope;
mod statement_plan;
mod type_schema;
pub use module_parameters::MssqlModuleParameters;
pub use parameter_context::{MAX_MSSQL_PARAMETER_CONTEXT_BYTES, MssqlParameterContextProof};
pub use relational_input::{
    MAX_MSSQL_RELATIONAL_INPUT_BINDINGS, MAX_MSSQL_RELATIONAL_INPUT_PROOF_BYTES, MssqlRelationalInputBinding,
    MssqlRelationalInputProof,
};
pub use statement_plan::{FinishedRuns, LastRun, MssqlStatementPlan};
pub use type_schema::*;

const MAX_CACHED_TEXT_BYTES: usize = 4 * 1024 * 1024;

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlCachedPayload {
    /// SQL Server DATALENGTH before redaction, in UTF-16 bytes. No value is inferred for a missing native body.
    pub source_utf16_bytes: Option<Counter>,
    /// SHA-256 of the original decoded UTF-8 text, independent of redaction and transport representation.
    pub native_sha256: Option<OriginalDigest>,
    pub payload: DefinitionPayload,
}
impl MssqlCachedPayload {
    pub fn is_valid(&self) -> bool {
        self.native_sha256.as_ref().is_none_or(OriginalDigest::can_be_opened)
            && self.payload.is_valid()
            && (!self.payload.is_available() || self.source_utf16_bytes.is_some() && self.native_sha256.is_some())
            && match &self.payload {
                DefinitionPayload::Available { text, .. } => text.len() <= MAX_CACHED_TEXT_BYTES,
                _ => true,
            }
    }
    fn redact_sql(&mut self, grammar: &culprit_model::GrammarProfile) {
        if self.payload.is_available() {
            let payload = self.payload.clone_redacted_for_grammar(grammar);
            self.payload = if matches!(&payload,DefinitionPayload::Available {text,..} if text.len()>MAX_CACHED_TEXT_BYTES)
            {
                DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
            } else {
                payload
            };
        }
    }
    fn redact(&mut self, redact: impl FnOnce(&str) -> DefinitionPayload) {
        if let DefinitionPayload::Available { text, .. } = &self.payload {
            let payload = redact(text);
            self.payload = if matches!(&payload,DefinitionPayload::Available {text,..} if text.len()>MAX_CACHED_TEXT_BYTES)
            {
                DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
            } else {
                payload
            };
        }
    }
}

/// Table-valued parameter bindings require available statement SQL; other relational inputs do not.
fn statement_identifies_inputs(sql: &DefinitionPayload, bindings: &[MssqlRelationalInputBinding]) -> bool {
    sql.is_available()
        || bindings
            .iter()
            .all(|binding| binding.input.kind != culprit_model::plan::facts::RelationalInputKind::TableValuedParameter)
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlCachedDefinition {
    pub context: CachedStatementContext,
    pub query_plan_hash: Option<String>,
    pub statement: MssqlCachedPayload,
    /// Estimated XML for the native statement offsets, not an arbitrary statement from the batch.
    pub estimated_plan: MssqlCachedPayload,
    /// Declared parameter kinds from this SQL handle's original module header, with a separately checked native
    /// plan-to-SQL-handle binding. This point evidence establishes neither input cardinality nor runtime ownership.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub module_parameters: Option<MssqlModuleParameters>,
    /// Independently observed current catalog context; never the retained plan's original compilation schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub current_type_schema: Option<MssqlCurrentTypeSchema>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub relational_input_proof: Option<MssqlRelationalInputProof>,
}
impl MssqlCachedDefinition {
    pub fn is_valid(&self) -> bool {
        self.context.is_valid()
            && self.query_plan_hash.as_deref().is_none_or(crate::plan_cache::runtime::native_query_hash)
            && self.statement.is_valid()
            && self.estimated_plan.is_valid()
            && self.module_parameters.as_ref().is_none_or(|parameters| parameters.is_valid_for(&self.context))
            && self
                .current_type_schema
                .as_ref()
                .is_none_or(|schema| schema.is_valid_for(&self.context, self.module_parameters.as_ref()))
            && self.relational_input_proof.as_ref().is_none_or(|proof| proof.matches_cached_contents(self))
    }
    pub fn accepts_relational_inputs(&self, bindings: &[MssqlRelationalInputBinding]) -> bool {
        self.estimated_plan.payload.is_available() && statement_identifies_inputs(&self.statement.payload, bindings)
    }
    pub fn is_complete_scope(&self) -> bool {
        self.context.identity.has_plan_handle()
            && !matches!(
                self.estimated_plan.payload,
                DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
            )
    }
}

impl ReadRow for MssqlCachedDefinition {
    const TEXTS: Texts<Self> = Texts::Masked(&[
        MaskedText {
            kind: DefinitionContentKind::Sql,
            at: "statement/payload",
            text: |row| Some(&row.statement.payload),
            mask: |row, grammar| row.statement.redact_sql(grammar),
        },
        MaskedText {
            kind: DefinitionContentKind::Plan,
            at: "estimated_plan/payload",
            text: |row| Some(&row.estimated_plan.payload),
            mask: |row, _| row.estimated_plan.redact(redact_showplan_payload),
        },
    ]);
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        self.context.identity.row_name().map(RowName::into_text)
    }

    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlRetainedPlanDefinition {
    pub context: CachedStatementContext,
    /// Complete bounded statement from this retained read's original native SQL handle and offsets.
    pub statement: MssqlCachedPayload,
    /// Original module declarations, qualified independently against this retained plan's native binding.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub module_parameters: Option<MssqlModuleParameters>,
    /// Current catalog context with its own native point clock, not historical compilation evidence.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub current_type_schema: Option<MssqlCurrentTypeSchema>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub relational_input_proof: Option<MssqlRelationalInputProof>,
    /// Scalar comparisons and direct native access bindings observed before literals were redacted.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub parameter_context_proof: Option<MssqlParameterContextProof>,
    /// Native statement-cache counter; it is not the number of measured executions in the XML batch.
    pub statement_executions: Option<Counter>,
    pub last_start_without_offset: Option<String>,
    /// Database-scoped LAST_QUERY_PLAN_STATS only; server trace flags may enable retention independently.
    pub database_last_query_plan_stats: Option<bool>,
    /// Last-known native batch XML may be simplified or lack runtime measurements. Nothing is executed to obtain it.
    pub batch_plan: MssqlCachedPayload,
}
impl ReadRow for MssqlRetainedPlanDefinition {
    const TEXTS: Texts<Self> = Texts::Masked(&[
        MaskedText {
            kind: DefinitionContentKind::Sql,
            at: "statement/payload",
            text: |row| Some(&row.statement.payload),
            mask: |row, grammar| row.statement.redact_sql(grammar),
        },
        MaskedText {
            kind: DefinitionContentKind::Plan,
            at: "batch_plan/payload",
            text: |row| Some(&row.batch_plan.payload),
            mask: |row, _| row.batch_plan.redact(redact_showplan_payload),
        },
    ]);
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        self.context.identity.row_name().map(RowName::into_text)
    }

    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}

impl MssqlRetainedPlanDefinition {
    pub fn is_valid(&self) -> bool {
        self.context.is_valid()
            && self.statement.is_valid()
            && self.module_parameters.as_ref().is_none_or(|parameters| parameters.is_valid_for(&self.context))
            && self
                .current_type_schema
                .as_ref()
                .is_none_or(|schema| schema.is_valid_for(&self.context, self.module_parameters.as_ref()))
            && self.statement_executions.is_some() == self.context.identity.has_plan_handle()
            && self.last_start_without_offset.as_deref().is_none_or(culprit_model::time::valid_local_time)
            && self.batch_plan.is_valid()
            && self.relational_input_proof.as_ref().is_none_or(|proof| proof.matches_retained_contents(self))
            && self.parameter_context_proof.as_ref().is_none_or(|proof| proof.matches_contents(self))
    }
    pub fn accepts_relational_inputs(&self, bindings: &[MssqlRelationalInputBinding]) -> bool {
        self.batch_plan.payload.is_available() && statement_identifies_inputs(&self.statement.payload, bindings)
    }
    pub fn accepts_parameter_context(&self) -> bool {
        self.batch_plan.payload.is_available()
    }
    pub fn is_complete_scope(&self) -> bool {
        self.context.identity.has_plan_handle()
            && !matches!(
                self.batch_plan.payload,
                DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::plan::facts::{RelationalInput, RelationalInputKind, RelationalInputProvenance};

    fn binding(kind: RelationalInputKind, provenance: RelationalInputProvenance) -> MssqlRelationalInputBinding {
        MssqlRelationalInputBinding { node_id: 1, input: RelationalInput { kind, provenance } }
    }

    #[test]
    fn tvp_bindings_require_available_sql_while_other_relational_inputs_do_not() {
        let missing = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
        let available = DefinitionPayload::sql_with_grammar("SELECT 1", culprit_mssql_portable::PROFILE.grammar());
        let tvp =
            [binding(RelationalInputKind::TableValuedParameter, RelationalInputProvenance::NativeParameterMetadata)];
        let table_var =
            [binding(RelationalInputKind::LocalTableVariable, RelationalInputProvenance::NativeDeclaration)];
        assert!(!statement_identifies_inputs(&missing, &tvp));
        assert!(statement_identifies_inputs(&available, &tvp));
        assert!(statement_identifies_inputs(&missing, &table_var));
    }

    fn cached_context(plan_handle: &str) -> CachedStatementContext {
        CachedStatementContext {
            identity: crate::plan_cache::runtime::CachedStatementIdentity {
                twin: 0,
                plan_handle: plan_handle.into(),
                sql_handle: "0xaabb".into(),
                statement_start_bytes: 0,
                statement_end_bytes: -1,
                created_without_offset: "2026-01-01T00:00:00.000".into(),
                plan_generation: "1".into(),
            },
            database_id: 7,
            query_hash: Some("0x0123456789abcdef".into()),
            origin: culprit_model::workload::StatementOrigin::Application,
            monitoring_template_id: None,
            source_text_bytes: Some(Counter::new(16)),
            source_text_complete: true,
        }
    }

    fn payload(payload: DefinitionPayload) -> MssqlCachedPayload {
        let available = payload.is_available();
        MssqlCachedPayload {
            source_utf16_bytes: available.then(|| Counter::new(16)),
            native_sha256: available.then(|| "a".repeat(64).into()),
            payload,
        }
    }

    #[test]
    fn cached_and_retained_definitions_gate_relational_inputs_parameter_context_and_scope() {
        let available_sql = DefinitionPayload::sql_with_grammar("SELECT 1", culprit_mssql_portable::PROFILE.grammar());
        let available_plan = DefinitionPayload::Available {
            text: "<ShowPlanXML/>".into(),
            sha256: culprit_model::Digest::parse(&"b".repeat(64)).unwrap(),
            redaction_version: culprit_model::plan::REDACTION_VERSION,
            recompile_on_execution: None,
            is_cut: false,
        };
        let not_collected = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
        let oversized = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized };
        let tvp =
            [binding(RelationalInputKind::TableValuedParameter, RelationalInputProvenance::NativeParameterMetadata)];
        let table_var =
            [binding(RelationalInputKind::LocalTableVariable, RelationalInputProvenance::NativeDeclaration)];

        let mut cached = MssqlCachedDefinition {
            context: cached_context("0xccdd"),
            query_plan_hash: None,
            statement: payload(available_sql.clone()),
            estimated_plan: payload(available_plan.clone()),
            module_parameters: None,
            current_type_schema: None,
            relational_input_proof: None,
        };
        assert!(cached.accepts_relational_inputs(&tvp));
        assert!(cached.accepts_relational_inputs(&table_var));
        assert!(cached.is_complete_scope());

        cached.statement = payload(not_collected.clone());
        assert!(!cached.accepts_relational_inputs(&tvp));
        assert!(cached.accepts_relational_inputs(&table_var));

        cached.estimated_plan = payload(oversized.clone());
        assert!(!cached.accepts_relational_inputs(&table_var));
        assert!(cached.is_complete_scope());

        cached.estimated_plan = payload(not_collected.clone());
        assert!(!cached.is_complete_scope());

        cached.estimated_plan = payload(available_plan.clone());
        cached.context = cached_context("0x0000");
        assert!(!cached.is_complete_scope());

        let mut retained = MssqlRetainedPlanDefinition {
            context: cached_context("0xccdd"),
            statement: payload(available_sql),
            module_parameters: None,
            current_type_schema: None,
            relational_input_proof: None,
            parameter_context_proof: None,
            statement_executions: Some(Counter::new(1)),
            last_start_without_offset: None,
            database_last_query_plan_stats: None,
            batch_plan: payload(available_plan),
        };
        assert!(retained.accepts_relational_inputs(&tvp));
        assert!(retained.accepts_parameter_context());
        assert!(retained.is_complete_scope());

        retained.statement = payload(not_collected.clone());
        assert!(!retained.accepts_relational_inputs(&tvp));
        assert!(retained.accepts_relational_inputs(&table_var));

        retained.batch_plan = payload(oversized);
        assert!(!retained.accepts_relational_inputs(&table_var));
        assert!(!retained.accepts_parameter_context());
        assert!(retained.is_complete_scope());

        retained.batch_plan = payload(not_collected);
        assert!(!retained.is_complete_scope());

        retained.batch_plan = payload(DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing });
        retained.context = cached_context("0x0000");
        assert!(!retained.is_complete_scope());
    }
}
