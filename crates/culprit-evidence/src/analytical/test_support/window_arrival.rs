//! What a warehouse answers when it is asked how much of a window has arrived. It doesn't record arrivals, so the time at
//! which the data was collected stands for them.
use super::window_analyses::{at, text, time};
use crate::analytical::{
    evidence::{HISTORY_LOOKBACK_DAYS, PublishedResourceContent, PublishedResourceQuery, RECENT_INTERVALS},
    read_store::AnalyticalReadPage,
};
use chrono::{DateTime, SecondsFormat, Utc};
use culprit_model::derived_diagnosis::DerivedInputRole;
use serde_json::{Map, Value, json};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

type Values = Map<String, Value>;

fn said(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

/// The time that a capture is about: its interval, or else when it was observed, or else when it was collected.
pub(super) fn time_of(values: &Values) -> [DateTime<Utc>; 2] {
    ["From", "Until"].map(|end| {
        let clocks =
            [format!("Interval{end}"), format!("Observed{end}"), "ObservedAt".into(), format!("Collected{end}")];
        clocks.iter().find_map(|clock| time(values, clock)).unwrap()
    })
}

pub(super) fn is_about(values: &Values, from: DateTime<Utc>, until: DateTime<Utc>) -> bool {
    let [starts, ends] = time_of(values);
    starts < until && (ends > from || starts >= from)
}

/// `published` are the publications of the database of the request.
pub fn window_arrival(published: &[Values], request: &PublishedResourceQuery) -> AnalyticalReadPage {
    let window = request.selection.window.as_ref().unwrap();
    let (from, until, as_of) = (at(&window.from), at(&window.until), at(&request.selection.as_of));
    let collected = |values: &Values| time(values, "CollectedUntil").unwrap();
    let known: Vec<_> = published.iter().filter(|values| collected(values) <= as_of).collect();
    let since = known.iter().copied().filter(|values| collected(values) >= from);
    let (analyses, captures): (Vec<&Values>, Vec<&Values>) =
        since.partition(|values| PublishedResourceContent::DerivedDiagnosis.accepts_publication(values));
    let inputs = analyses
        .iter()
        .flat_map(|values| values["SourceDescription"].pointer("/observation/data/inputs").and_then(Value::as_array))
        .flatten()
        .filter_map(|input| Some((input.pointer("/capture/capture/observation_id")?.as_str()?, &input["role"])))
        .collect::<Vec<_>>();
    let analyzed: BTreeSet<_> = inputs.iter().map(|(id, _)| *id).collect();
    let observed = json!(DerivedInputRole::Observation);
    let ids: BTreeSet<_> = known.iter().map(|values| text(values, "ObservationId")).collect();
    let awaited: BTreeSet<_> =
        inputs.iter().filter(|(id, role)| **role == observed && !ids.contains(id)).map(|(id, _)| *id).collect();

    let is_history = |values: &Values| PublishedResourceContent::QueryHistory.accepts_publication(values);
    let mut intervals = BTreeMap::new();
    for values in captures.iter().filter(|values| is_history(values)) {
        if time(values, "IntervalFrom").unwrap() < until && time(values, "IntervalUntil").unwrap() > from {
            let interval = (text(values, "SourceId"), text(values, "IntervalId"));
            *intervals.entry(interval).or_insert(false) |= analyzed.contains(text(values, "ObservationId"));
        }
    }
    let about = captures.iter().filter(|values| is_about(values, from, until));
    let about: BTreeSet<_> = about.map(|values| text(values, "ObservationId")).collect();

    let since = from - chrono::Duration::days(HISTORY_LOOKBACK_DAYS.into());
    let mut history = BTreeMap::<(Reverse<DateTime<Utc>>, DateTime<Utc>), DateTime<Utc>>::new();
    for values in known.iter().filter(|values| is_history(values) && collected(values) >= since) {
        let (starts, ends) = (time(values, "IntervalFrom").unwrap(), time(values, "IntervalUntil").unwrap());
        if collected(values) >= ends {
            let arrived = history.entry((Reverse(ends), starts)).or_insert(collected(values));
            *arrived = collected(values).min(*arrived);
        }
    }
    let history: Vec<_> = history
        .iter()
        .take(RECENT_INTERVALS)
        .map(|((Reverse(ends), starts), arrived)| json!([said(*starts), said(*ends), said(*arrived)]).to_string())
        .collect();
    let newest = known.iter().map(|values| collected(values)).max();
    let row = vec![
        json!(intervals.values().filter(|is_analyzed| !**is_analyzed).count()),
        json!(about.len()),
        json!(awaited.len()),
        json!(newest.map(said).unwrap_or_default()),
        json!(json!(history).to_string()),
    ];
    let rows = vec![row];
    AnalyticalReadPage { response_bytes: serde_json::to_vec(&rows).unwrap().len(), rows }
}
