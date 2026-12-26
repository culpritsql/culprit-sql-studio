//! What a warehouse answers when it is asked what else was read about a window.
use super::{
    window_analyses::{at, text, time},
    window_arrival::{is_about, time_of},
};
use crate::analytical::{
    evidence::{MAX_WINDOW_PARTS, PublishedResourceContent, WindowPartsQuery},
    read_store::AnalyticalReadPage,
};
use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use std::{cmp::Reverse, collections::BTreeMap};

type Values = Map<String, Value>;

/// `published` are the publications of the database of the request.
pub fn window_parts(published: &[Values], request: &WindowPartsQuery) -> AnalyticalReadPage {
    let selection = &request.window.selection;
    let window = selection.window.as_ref().unwrap();
    let (from, until, as_of) = (at(&window.from), at(&window.until), at(&selection.as_of));
    let collected = |values: &Values| time(values, "CollectedUntil").unwrap();
    let known: Vec<_> = published.iter().filter(|values| collected(values) <= as_of).collect();
    let dataset = |values: &Values| values["Dataset"].as_str().unwrap_or_default().to_owned();
    let names = WindowPartsQuery::catalogs().unwrap();

    // By dataset and time of the read: the newest history that it explains.
    let mut heads = BTreeMap::<(String, DateTime<Utc>), DateTime<Utc>>::new();
    for moment in request.catalogs_as_of.iter().map(|moment| at(&moment.canonical())) {
        let mut newest = BTreeMap::new();
        for values in known.iter().filter(|values| names.contains(&dataset(values)) && collected(values) <= moment) {
            let head = newest.entry(dataset(values)).or_insert(collected(values));
            *head = collected(values).max(*head);
        }
        for head in newest {
            let explains = heads.entry(head).or_insert(moment);
            *explains = moment.max(*explains);
        }
    }
    let mut parts = BTreeMap::new();
    let mut kinds = BTreeMap::<_, Vec<_>>::new();
    for values in known {
        let (range, rows) = (text(values, "RangeId"), rows_of(values));
        if let Some(moment) = heads.get(&(dataset(values), collected(values))) {
            parts.insert((0, Reverse(Some(*moment)), rows, range), range);
            continue;
        }
        let is_read_apart = [PublishedResourceContent::DerivedDiagnosis, PublishedResourceContent::QueryHistory]
            .iter()
            .any(|content| content.accepts_publication(values));
        if !is_read_apart && collected(values) >= from && is_about(values, from, until) {
            let kind = (text(values, "LogicalSourceId"), dataset(values));
            kinds.entry(kind).or_default().push((rows == 0, Reverse(time_of(values)[1]), range, rows));
        }
    }
    for mut captures in kinds.into_values() {
        captures.sort();
        for (turn, (.., range, rows)) in captures.into_iter().enumerate() {
            parts.insert((turn + 1, Reverse(None), rows, range), range);
        }
    }
    let rows: Vec<_> =
        parts.into_values().take(MAX_WINDOW_PARTS as usize + 1).map(|range| vec![json!(range)]).collect();
    AnalyticalReadPage { response_bytes: serde_json::to_vec(&rows).unwrap().len(), rows }
}

fn rows_of(values: &Values) -> u64 {
    values["Batches"].as_array().into_iter().flatten().filter_map(|batch| batch["rows"].as_u64()).sum()
}
