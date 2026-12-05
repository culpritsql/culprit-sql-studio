use super::*;
use crate::evidence::NativeProjection;
use crate::{DerivedContextIssue as Issue, EngineId, locate_error};

impl CatalogContext {
    pub(super) fn project(
        &mut self,
        input: u16,
        original: &dyn OriginalProjection<NativeProjection>,
        engine: EngineId,
    ) -> Result<()> {
        let native = original.source().observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
        if !complete(original) {
            self.issue(Issue::PartialCatalog);
            return Ok(());
        }
        if native.dataset != SnapshotDataset::Settings && engine != crate::engine_ids::MSSQL {
            return match engine.as_str() {
                "postgres" => self.project_postgres_dataset(native.dataset, input, original),
                "yugabyte" => self.project_yugabyte_dataset(native.dataset, input, original),
                "mysql" => self.project_mysql_dataset(native.dataset, input, original),
                _ => {
                    self.issue(Issue::PartialCatalog);
                    Ok(())
                }
            };
        }
        let mut projected = true;
        for (position, row) in original.records().iter().enumerate() {
            match (native.dataset, &row.row().record) {
                (SnapshotDataset::Settings, TelemetryRecord::Setting(setting)) => {
                    match settings::project_for_checks(original, setting, engine.clone()) {
                        Ok(Some(setting)) => self.settings.push(setting),
                        Ok(None) => {}
                        Err(issue) => {
                            self.issue(issue);
                            projected = false;
                        }
                    }
                }
                (dataset, record) => projected &= self.project_mssql_record(dataset, record, input, position),
            }
        }
        if !projected {
            self.issue(Issue::PartialCatalog);
        }
        self.settings_complete = native.dataset == SnapshotDataset::Settings && projected || self.settings_complete;
        if projected {
            self.projected_datasets.push(native.dataset);
        }
        self.inputs.push(input);
        for coverage in &native.sources {
            let mut outcome = crate::retained_synthesis::collected_resources::read_outcome(
                coverage,
                coverage.records as usize,
                true,
            )?;
            if !projected && matches!(outcome.state, SourceState::Collected | SourceState::Empty) {
                outcome.state = SourceState::Partial;
                outcome.reason =
                    Some(crate::LocalizedText::new(crate::message!("view.synthesis.context.catalog_projection")));
            }
            self.sources.push(outcome);
        }
        Ok(())
    }
}
