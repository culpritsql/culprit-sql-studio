//! What a warehouse answers when it is asked for the newest publication of each database, or of the ones with a name.
use crate::analytical::{
    evidence::{FleetResourceQuery, PublishedResourceContent},
    read_store::AnalyticalReadPage,
};
use culprit_model::parse_utc_instant;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

type Values = Map<String, Value>;

/// `published` are the publications of a contract: each row with its values.
pub fn fleet_candidates<'a>(
    published: impl Iterator<Item = (&'a Vec<Value>, Values)>,
    request: &FleetResourceQuery,
) -> AnalyticalReadPage {
    let is_analysis = |values: &Values| PublishedResourceContent::DerivedDiagnosis.accepts_publication(values);
    let order = |values: &Values| {
        let position = ["SourceId", "RangeId"].map(|column| text(values, column).to_owned());
        (is_analysis(values), parse_utc_instant(text(values, "CollectedUntil")).unwrap(), position)
    };
    let mut newest = BTreeMap::<String, (&Vec<Value>, Values)>::new();
    for (row, values) in published {
        let id = text(&values, "ResourceId").to_owned();
        let is_asked_for = text(&values, "RecoveryStoreId") == request.recovery_store_id
            && request.content.accepts_publication(&values)
            && if request.name.is_some() {
                !values["DatabaseSelector"].is_null()
            } else {
                values["ResourceKind"] == json!("database")
            }
            && request.selection.accepts_acquisition(text(&values, "CollectedFrom"), text(&values, "CollectedUntil"))
            && request.selection.after.as_ref().is_none_or(|cursor| id > cursor.resource_id);
        if is_asked_for && newest.get(&id).is_none_or(|(_, known)| order(known) < order(&values)) {
            newest.insert(id, (row, values));
        }
    }
    let named = newest.into_values().filter(|(_, values)| {
        let display = &values["SourceDescription"]["observation"]["data"]["display"];
        request.name.as_ref().is_none_or(|name| {
            is_analysis(values)
                && ["connection_alias", "database_name"].iter().any(|label| display[label] == json!(name))
        })
    });
    let rows: Vec<_> = named.take(request.selection.page_rows as usize + 1).map(|(row, _)| row.clone()).collect();
    AnalyticalReadPage { response_bytes: serde_json::to_vec(&rows).unwrap().len(), rows }
}

fn text<'a>(values: &'a Values, column: &str) -> &'a str {
    values[column].as_str().unwrap()
}
