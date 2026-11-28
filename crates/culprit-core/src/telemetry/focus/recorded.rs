//! A bounded historical lookup derives its identity from one authenticated terminal record.
use super::*;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
pub enum RecordedExecutionLookup {
    ClickHouse { execution: ClickHouseInvestigation },
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct RecordedExecutionFocus {
    pub parent: DiagnosticEvidenceRef,
    pub scope: DiagnosticScope,
    pub lookup: RecordedExecutionLookup,
}

impl DiagnosticOriginalCondition {
    pub fn recorded_execution_selector(&self) -> Option<RecipeSelector> {
        match self {
            Self::ClickHouse { incident, subject: Some(_) } if incident.has_execution_lookup() => {
                Some(RecipeSelector::ClickHouseInvestigation)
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

impl DiagnosticScope {
    pub fn recorded_execution_selector(&self) -> Option<RecipeSelector> {
        if !self.is_valid() || self.partition != SourcePartition::Target {
            return None;
        }
        let db = self.target.database()?;
        match self.population {
            DiagnosticPopulation::Source { source: DiagnosticSourceKind::ClickHouseOperational, .. }
                if db.engine == crate::Engine::Clickhouse
                    && db.incarnation.as_deref().is_some_and(valid_key)
                    && self.source == CLICKHOUSE_OPERATIONAL_SOURCE =>
            {
                Some(RecipeSelector::ClickHouseInvestigation)
            }
            _ => None,
        }
    }
}

impl RecordedExecutionFocus {
    pub fn from_record(
        source: &CollectionDescription,
        row: &ExportedRecord,
        parent: &DiagnosticEvidenceRef,
    ) -> Option<Self> {
        let condition = DiagnosticOriginalCondition::from_record(source, &row.record)?;
        condition.recorded_execution_selector()?;
        let actual =
            DiagnosticEvidenceRef::from_export(source, &parent.manifest_sha256, row, parent.row_ordinal).ok()?;
        if actual != *parent {
            return None;
        }
        let execution = row.record.clickhouse_observation()?.execution_lookup(source.target.database()?)?;
        let focus = Self {
            parent: parent.clone(),
            scope: DiagnosticScope::from_source(source).ok()?,
            lookup: RecordedExecutionLookup::ClickHouse { execution },
        };
        focus.is_valid().then_some(focus)
    }
    pub fn selector(&self) -> RecipeSelector {
        match self.lookup {
            RecordedExecutionLookup::ClickHouse { .. } => RecipeSelector::ClickHouseInvestigation,
        }
    }
    pub fn selection(&self) -> CollectionSelection {
        match &self.lookup {
            RecordedExecutionLookup::ClickHouse { execution } => {
                CollectionSelection::ClickHouseInvestigation { focus: Box::new(execution.clone()) }
            }
        }
    }
    pub fn is_valid(&self) -> bool {
        self.parent.is_valid()
            && self.parent.stream == TelemetryStream::OperationalSamples
            && self.scope.recorded_execution_selector() == Some(self.selector())
            && match &self.lookup {
                RecordedExecutionLookup::ClickHouse { execution } => {
                    execution.is_valid() && self.scope.target.database() == Some(&execution.target)
                }
            }
    }
}
