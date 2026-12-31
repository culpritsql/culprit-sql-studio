//! What a warehouse answers when it is asked which incidents may belong to an answer.
use crate::analytical::{
    evidence::{IncidentCandidateSelection, IncidentDiscoveryRequest},
    read_store::AnalyticalReadPage,
};
use culprit_model::parse_utc_instant;
use culprit_protocol::{DiagnosticLifecycle, IncidentDatabaseSelector};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

type Values = Map<String, Value>;

/// `known` are the rows about incidents of every contract: each row with its values.
pub fn incident_candidates<'a>(
    known: impl Iterator<Item = (&'a Vec<Value>, Values)>,
    contract: &str,
    request: &IncidentDiscoveryRequest,
) -> AnalyticalReadPage {
    let at = |text: &str| parse_utc_instant(text).unwrap();
    let known: Vec<_> = known.filter(|(_, values)| values["ContractId"] == json!(contract)).collect();
    let open = open_ones(known.iter().map(|(_, values)| values), &request.recorded_before);
    let mut found: Vec<_> = known
        .into_iter()
        .filter(|(_, values)| {
            let time = |column: &str| values[column].as_str().map(at);
            let is_about = |one: &IncidentDatabaseSelector| values["DatabaseSelector"] == json!(one.key());
            let is_selected = match &request.selection {
                IncidentCandidateSelection::Around { from, until, database } => {
                    let (from, until) = (at(from), at(until));
                    let touches = |start: &str, end: &str| {
                        time(start).zip(time(end)).is_some_and(|(start, end)| start < until && end >= from)
                    };
                    is_about(database)
                        && (touches("OriginalObservedFrom", "OriginalObservedUntil")
                            || touches("OriginalIntervalFrom", "OriginalIntervalUntil")
                            || time("RecordedAt").is_some_and(|recorded| recorded >= from && recorded < until))
                }
                IncidentCandidateSelection::Episode { episode_id, controller_version, database } => {
                    is_about(database)
                        && values["EpisodeId"] == json!(episode_id)
                        && values["ControllerVersion"] == json!(controller_version)
                }
                IncidentCandidateSelection::Open { targets, any_server, from } => {
                    (*any_server && values["ResourceKind"] != json!("database") || targets.iter().any(is_about))
                        && !values["DatabaseSelector"].is_null()
                        && time("CollectedUntil").is_some_and(|until| until >= at(from))
                        && open.contains(&incident_position(values))
                }
            };
            is_selected
                && time("RecordedAt").is_some_and(|recorded| recorded <= at(&request.recorded_before))
                && request.after.as_ref().is_none_or(|cursor| {
                    let last = &cursor.position;
                    let revision = last.revision.to_string();
                    incident_position(values)
                        > (
                            last.episode_id.clone(),
                            last.controller_version.into(),
                            (revision.len(), revision),
                            (last.range_id.clone(), last.batch_id.clone(), last.row_ordinal.into()),
                        )
                })
        })
        .collect();
    found.sort_by_key(|(_, values)| incident_position(values));
    let rows: Vec<_> = found.into_iter().take(request.page_rows as usize + 1).map(|(row, _)| row.clone()).collect();
    AnalyticalReadPage { response_bytes: serde_json::to_vec(&rows).unwrap().len(), rows }
}

type IncidentPosition = (String, u64, (usize, String), (String, String, u64));

fn incident_position(values: &Values) -> IncidentPosition {
    let own = |column: &str| text(values, column).to_owned();
    let number = |column: &str| values[column].as_u64().unwrap();
    let revision = own("Revision");
    (
        own("EpisodeId"),
        number("ControllerVersion"),
        (revision.len(), revision),
        (own("RangeId"), own("BatchId"), number("RowOrdinal")),
    )
}

/// The newest state of every incident that didn't end in it.
fn open_ones<'a>(all: impl Iterator<Item = &'a Values>, recorded_before: &str) -> BTreeSet<IncidentPosition> {
    let at = |text: &str| parse_utc_instant(text).unwrap();
    let mut newest = BTreeMap::new();
    for values in all.filter(|values| at(text(values, "RecordedAt")) <= at(recorded_before)) {
        let (episode, controller, revision, (range, batch, row)) = incident_position(values);
        let state = (revision, at(text(values, "CollectedUntil")), range, batch, row, text(values, "Lifecycle"));
        let known = newest.entry((episode, controller)).or_insert_with(|| state.clone());
        *known = state.max(known.clone());
    }
    let ended: Vec<_> = DiagnosticLifecycle::ALL.iter().filter(|lifecycle| lifecycle.has_ended()).collect();
    let goes_on = |lifecycle: &str| ended.iter().all(|ended| json!(ended) != json!(lifecycle));
    let open = newest.into_iter().filter(|(_, state)| goes_on(state.5));
    open.map(|((episode, controller), (revision, _, range, batch, row, _))| {
        (episode, controller, revision, (range, batch, row))
    })
    .collect()
}

fn text<'a>(values: &'a Values, column: &str) -> &'a str {
    values[column].as_str().unwrap()
}
