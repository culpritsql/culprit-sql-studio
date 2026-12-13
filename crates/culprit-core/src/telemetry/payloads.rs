//! One inventory of definition payloads and their locations in the native export contract.
use culprit_protocol::{DefinitionContentKind, RecordedStatement};

use super::{ObjectDefinitionFact, TelemetryRecord, TuningFact};
use culprit_model::plan::DefinitionPayload;
use std::borrow::Cow;
impl RecordedStatement for super::ActivityObservation {
    fn recorded_statement(&self) -> &DefinitionPayload {
        &self.statement
    }
}

impl RecordedStatement for super::ActivityRequestFocus {
    fn recorded_statement(&self) -> &DefinitionPayload {
        self.original.recorded_statement()
    }
}

impl RecordedStatement for super::MssqlReadableSecondaryRecoveryPoint {
    fn recorded_statement(&self) -> &DefinitionPayload {
        self.focus.recorded_statement()
    }
}

#[cfg(test)]
use {super::ObjectDefinitionRecord, culprit_mssql::catalog::columns::MssqlColumnDefinition};

use culprit_protocol::DefinitionReference;
fn reference<'a>(
    kind: DefinitionContentKind,
    pointer: impl Into<Cow<'static, str>>,
    payload: &'a DefinitionPayload,
) -> DefinitionReference<'a> {
    DefinitionReference { kind, pointer: pointer.into(), payload }
}
fn sql_reference<'a>(pointer: impl Into<Cow<'static, str>>, payload: &'a DefinitionPayload) -> DefinitionReference<'a> {
    reference(DefinitionContentKind::Sql, pointer, payload)
}
fn plan_reference<'a>(
    pointer: impl Into<Cow<'static, str>>,
    payload: &'a DefinitionPayload,
) -> DefinitionReference<'a> {
    reference(DefinitionContentKind::Plan, pointer, payload)
}
fn expression_reference<'a>(
    pointer: impl Into<Cow<'static, str>>,
    payload: &'a DefinitionPayload,
) -> DefinitionReference<'a> {
    reference(DefinitionContentKind::Expression, pointer, payload)
}
fn definition_reference<'a>(
    pointer: impl Into<Cow<'static, str>>,
    payload: &'a DefinitionPayload,
) -> DefinitionReference<'a> {
    reference(DefinitionContentKind::Definition, pointer, payload)
}
impl TelemetryRecord {
    pub fn definition_payloads(&self) -> impl Iterator<Item = DefinitionReference<'_>> {
        let payload = match self {
            Self::QueryDefinition(row) => Some(sql_reference("/record/data/sql", &row.sql)),
            Self::PlanDefinition(row) => Some(plan_reference("/record/data/plan", &row.plan)),
            Self::Activity(row) => Some(sql_reference("/record/data/statement", &row.statement)),
            Self::Operational(row) => return row.body.definition_fields().into_iter(),
            Self::Tuning(row) => return row.fact.definition_fields().into_iter(),
            Self::ObjectDefinition(row) => return row.fact.definition_fields().into_iter(),
            // Redacted derived SQL is intentionally retained directly in Gold. It is not a native definition
            // payload; canonical export sanitizes it and the derived row validates its typed payloads.
            Self::CollectorConnection(_)
            | Self::DerivedIncident(_)
            | Self::DerivedFinding(_)
            | Self::DerivedChange(_)
            | Self::QueryRuntime(_)
            | Self::QueryWaits(_)
            | Self::ResourceSample(_)
            | Self::DiagnosticCheckpoint(_)
            | Self::Deadlock(_)
            | Self::WaitCounter(_)
            | Self::Replication(_)
            | Self::Setting(_) => None,
        };
        payload.into_iter().collect::<Vec<_>>().into_iter()
    }
}
impl ObjectDefinitionFact {
    pub fn definition_payloads(&self) -> impl Iterator<Item = DefinitionReference<'_>> {
        self.definition_fields().into_iter()
    }
    fn definition_fields(&self) -> Vec<DefinitionReference<'_>> {
        match self {
            Self::NativeCatalog(catalog) => [
                catalog
                    .definition
                    .as_ref()
                    .map(|value| definition_reference("/record/data/fact/data/definition/payload", &value.payload)),
                catalog
                    .predicate
                    .as_ref()
                    .map(|value| expression_reference("/record/data/fact/data/predicate/payload", &value.payload)),
            ]
            .into_iter()
            .flatten()
            .collect(),
            Self::Statement(statement) => vec![sql_reference("/record/data/fact/data/sql", &statement.sql)],
            Self::RetainedPlan(value) => {
                vec![plan_reference("/record/data/fact/data/definition/plan", &value.definition.plan)]
            }
            Self::Engine(fact) => fact.definition_fields("/record/data/fact/data/fact/data"),
        }
    }
}
impl TuningFact {
    fn definition_fields(&self) -> Vec<DefinitionReference<'_>> {
        match self {
            Self::Engine(fact) => fact.definition_fields("/record/data/fact/data/fact/data"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{MssqlColumnDefinition, ObjectDefinitionFact, ObjectDefinitionRecord, TelemetryRecord};
    use culprit_protocol::DefinitionContentKind;

    #[test]
    fn named_payloads_resolve_to_the_exact_native_value_without_inspecting_arbitrary_json_fields() {
        let column =
            serde_json::from_str::<MssqlColumnDefinition>(include_str!("../../../../fixtures/telemetry-column.json"))
                .unwrap();
        let record = TelemetryRecord::ObjectDefinition(
            ObjectDefinitionRecord::new(
                "columns".into(),
                ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlColumn(
                    Box::new(column),
                ))),
            )
            .unwrap(),
        );
        let value = serde_json::json!({"record":record});
        let fields = record.definition_payloads().collect::<Vec<_>>();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].kind, DefinitionContentKind::Expression);
        for field in fields {
            assert_eq!(value.pointer(field.pointer.as_ref()).unwrap(), &serde_json::to_value(field.payload).unwrap());
        }
    }
}
