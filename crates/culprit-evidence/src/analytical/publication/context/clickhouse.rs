use super::*;
use culprit_core::facts::ClickhouseFact;
use culprit_model::locate_error;

#[derive(Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
enum PublicObservation<'a> {
    ClickHouseInvestigation { snapshot: &'a StateSnapshotDescription, focus_key: String },
}

pub(super) fn project(value: &SourceObservation, fact: &ClickhouseFact) -> Result<Value> {
    let projected = match (value, fact) {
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
