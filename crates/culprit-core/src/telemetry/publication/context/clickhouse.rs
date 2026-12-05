use super::*;
use crate::facts::ClickhouseFact;
use culprit_model::locate_error;

#[derive(Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
enum PublicObservation<'a> {
    ClickHouseInvestigation { snapshot: &'a StateSnapshotDescription, focus_key: String },
}

pub(crate) trait PublishedScope {
    fn project_observation(&self, value: &SourceObservation) -> Result<Value>;
}

impl PublishedScope for ClickhouseFact {
    fn project_observation(&self, value: &SourceObservation) -> Result<Value> {
        let projected = match (value, self) {
            (
                SourceObservation::Snapshot { snapshot, header: None, .. },
                ClickhouseFact::ClickHouseInvestigationScope { focus },
            ) => PublicObservation::ClickHouseInvestigation { snapshot, focus_key: focus.key()? },
            _ => {
                return Err(locate_error!(
                    DeliveryProblem::Integrity.error(),
                    "evidence.publication_context.clickhouse_fact"
                ));
            }
        };
        serialize(projected)
    }
}
