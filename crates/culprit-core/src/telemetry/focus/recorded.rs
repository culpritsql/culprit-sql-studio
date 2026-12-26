//! A bounded historical lookup derives its identity from one authenticated terminal record.
use super::{
    CollectionDescription, Deserialize, DiagnosticEvidenceRef, Serialize, SourcePartition, TS, TelemetryStream,
};
use crate::facts::ClickHouseInvestigationSelection;
use crate::telemetry::{
    CollectionSelection, DiagnosticOriginalCondition, DiagnosticPopulation, DiagnosticScope, DiagnosticSignal,
    DiagnosticSourceKind, EngineCondition, EngineConditionSource, ExportedRecord, FocusedRecipeKind, RecipeSelector,
};
use culprit_clickhouse_knowledge::evidence::ClickHouseInvestigation;
use culprit_clickhouse_knowledge::health::original::recorded_execution_target;
use culprit_clickhouse_knowledge::own_conditions::{ClickhouseCondition, ClickhouseConditionFamily};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum RecordedExecutionLookup {
    ClickHouse { execution: ClickHouseInvestigation },
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct RecordedExecutionFocus {
    pub parent: DiagnosticEvidenceRef,
    pub scope: DiagnosticScope,
    pub lookup: RecordedExecutionLookup,
}

impl DiagnosticOriginalCondition {
    pub fn recorded_execution_selector(&self) -> Option<RecipeSelector> {
        match self {
            Self::Engine(EngineCondition::Clickhouse(ClickhouseCondition::Recorded(condition)))
                if condition.allows_recorded_execution() =>
            {
                Some(RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution))
            }
            _ => None,
        }
    }
}

impl DiagnosticSignal {
    pub fn recorded_execution_selector(&self) -> Option<RecipeSelector> {
        match self {
            Self::OriginalObservation { condition, .. } => condition.recorded_execution_selector(),
            _ => None,
        }
    }
}

impl RecordedExecutionFocus {
    pub fn selector_for_scope(scope: &DiagnosticScope) -> Option<RecipeSelector> {
        if !scope.is_valid() || scope.partition != SourcePartition::Target {
            return None;
        }
        let database = scope.target.database()?;
        (matches!(
            scope.population,
            DiagnosticPopulation::Source {
                source: DiagnosticSourceKind::Engine(EngineConditionSource::Clickhouse(
                    ClickhouseConditionFamily::Operational
                )),
                ..
            }
        ) && recorded_execution_target(database, &scope.source))
        .then_some(RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution))
    }

    pub fn from_record(
        source: &CollectionDescription,
        row: &ExportedRecord,
        parent: &DiagnosticEvidenceRef,
    ) -> Option<Self> {
        let DiagnosticOriginalCondition::Engine(EngineCondition::Clickhouse(ClickhouseCondition::Recorded(condition))) =
            DiagnosticOriginalCondition::from_record(source, &row.record)?
        else {
            return None;
        };
        if !condition.allows_recorded_execution() {
            return None;
        }
        let actual =
            DiagnosticEvidenceRef::from_export(source, &parent.manifest_sha256, row, parent.row_ordinal).ok()?;
        if actual != *parent {
            return None;
        }
        let execution = condition.execution_lookup(row.record.clickhouse_observation()?, source.target.database()?)?;
        let focus = Self {
            parent: parent.clone(),
            scope: source.diagnostic_scope().ok()?,
            lookup: RecordedExecutionLookup::ClickHouse { execution },
        };
        focus.is_valid().then_some(focus)
    }
    pub fn selector(&self) -> RecipeSelector {
        match self.lookup {
            RecordedExecutionLookup::ClickHouse { .. } => RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution),
        }
    }
    pub fn selection(&self) -> CollectionSelection {
        match &self.lookup {
            RecordedExecutionLookup::ClickHouse { execution } => execution.selection(),
        }
    }
    pub fn is_valid(&self) -> bool {
        self.parent.is_valid()
            && self.parent.stream == TelemetryStream::OperationalSamples
            && Self::selector_for_scope(&self.scope) == Some(self.selector())
            && match &self.lookup {
                RecordedExecutionLookup::ClickHouse { execution } => {
                    execution.is_valid() && self.scope.target.database() == Some(&execution.target)
                }
            }
    }
}

impl RecordedExecutionLookup {
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        match self {
            Self::ClickHouse { .. } => Some(crate::engines::admission_ids::CLICKHOUSE),
        }
    }
}
