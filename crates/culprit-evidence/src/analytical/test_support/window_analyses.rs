//! What a warehouse answers when it is asked which analyses answer a window. It ranks with the rule itself, so a test of
//! the product's read sees the order that the stores have in their own language.
use crate::analytical::{
    evidence::{PublishedResourceContent, PublishedResourceQuery},
    ranked_answers::{OPEN_WITHOUT_NEWS_DAYS, Reading, worst_first},
    read_store::AnalyticalReadPage,
};
use chrono::{DateTime, Utc};
use culprit_model::{UtcInstant, derived_diagnosis::DerivedAttributionStatus, finding::Confidence, parse_utc_instant};
use culprit_protocol::{
    DiagnosticLifecycle, TelemetryStream, batch_id,
    derived_diagnosis::{DerivedAnswerKind, RankedAnswer},
    is_in_window,
};
use serde_json::{Map, Value, json};
use std::{cmp::Reverse, collections::BTreeMap};

type Values = Map<String, Value>;
const DERIVED: [TelemetryStream; 3] =
    [TelemetryStream::DerivedIncidents, TelemetryStream::DerivedFindings, TelemetryStream::DerivedChanges];

/// `published` are the publications of the database of the request, and `rows` gives the rows of a batch.
pub fn window_analyses(
    published: &[Values],
    rows: impl Fn(&str, TelemetryStream) -> Vec<Values>,
    request: &PublishedResourceQuery,
) -> AnalyticalReadPage {
    let window = request.selection.window.as_ref().unwrap();
    let (from, until, as_of) = (at(&window.from), at(&window.until), at(&request.selection.as_of));
    let since = from - chrono::Duration::days(OPEN_WITHOUT_NEWS_DAYS.into());
    let published: Vec<_> = published
        .iter()
        .filter(|values| {
            time(values, "CollectedUntil").is_some_and(|collected| collected >= since && collected <= as_of)
        })
        .collect();
    let histories: Vec<_> = published
        .iter()
        .filter(|values| PublishedResourceContent::QueryHistory.accepts_publication(values))
        .filter(|values| touches(values, "Interval", |start, end| start < until && end > from) == Some(true))
        .map(|values| text(values, "ObservationId"))
        .collect();
    let analyses: Vec<_> = published
        .iter()
        .filter(|values| PublishedResourceContent::DerivedDiagnosis.accepts_publication(values))
        .map(|values| {
            (*values, DERIVED.map(|stream| rows(&batch_id(text(values, "ObservationId"), stream).unwrap(), stream)))
        })
        .collect();
    // Of several analyses of one revision the newest counts.
    let mut revisions = BTreeMap::new();
    let mut findings = vec![];
    for (values, [incidents, found, _]) in &analyses {
        let range = text(values, "RangeId");
        for row in incidents {
            let recorded = (time(row, "RecordedAt"), text(row, "AnalysisId"), Reverse(range));
            let newest = revisions.entry((text(row, "CaseId"), row["Revision"].to_string())).or_insert((recorded, row));
            if newest.0 < recorded {
                *newest = (recorded, row);
            }
        }
        findings.extend(found.iter().map(|row| finding(range, row)));
    }
    let incidents = revisions.into_values().map(|((.., Reverse(range)), row)| incident(range, row));
    let ranked = worst_first(incidents.chain(findings), window).unwrap();
    let mut held = BTreeMap::<&str, (usize, Vec<String>)>::new();
    for (rank, case) in ranked.worst.iter().enumerate() {
        let kind = serde_json::to_value(case.kind).unwrap();
        let (from, until) = (case.seen_from.canonical(), case.seen_until.canonical());
        let case_text = json!([kind, case.case_id, from, until, case.readings.to_string()]).to_string();
        held.entry(&case.analysis_id).or_insert((rank, vec![])).1.push(case_text);
    }

    let (mut listed, mut analyzed, mut unread) = (vec![], 0, 0);
    for (values, rows) in &analyses {
        let range = text(values, "RangeId");
        let description = &values["SourceDescription"]["observation"]["data"];
        let inputs = description["inputs"].as_array().unwrap();
        let read = |id: &&str| inputs.iter().any(|input| input["capture"]["capture"]["observation_id"] == **id);
        let has_looked = time(values, "CollectedUntil").is_some_and(|collected| collected >= from)
            && (touches(values, "Observed", |start, end| is_in_window([&start, &end], [&from, &until]))
                .unwrap_or(true)
                || histories.iter().any(read));
        let announced =
            ["incidents", "findings", "changes"].map(|count| description["counts"][count].as_u64().unwrap());
        let (announced, stored) = (announced.iter().sum::<u64>(), rows.iter().map(Vec::len).sum::<usize>() as u64);
        analyzed += u32::from(has_looked);
        let seen = time(values, "ObservedUntil");
        // One that doesn't say what time it looked at may have looked at this one.
        unread += u32::from(has_looked && (stored < announced || seen.is_none()));
        match held.remove(range) {
            Some((rank, cases)) => listed.push(((0, rank, Reverse(None), range), cases)),
            None if has_looked && announced + stored > 0 => listed.push(((1, 0, Reverse(seen), range), vec![])),
            None if has_looked => listed.push(((2, 0, Reverse(seen), range), vec![])),
            None => {}
        }
    }
    listed.sort();
    if let Some(looked) = listed.iter().position(|((part, ..), _)| *part == 2) {
        listed.truncate(looked.max(1));
    }
    let after = request.selection.after.as_ref().map(|cursor| cursor.position.range_id.as_str());
    let next = listed.iter().position(|((.., range), _)| Some(*range) == after).map_or(0, |place| place + 1);
    let mut cases_until = 0;
    let all = listed.iter().map(|((.., range), cases)| {
        cases_until += cases.len();
        vec![
            json!(range),
            json!(ranked.cases),
            json!(analyzed),
            json!(unread),
            json!(cases_until),
            json!(serde_json::to_string(cases).unwrap()),
        ]
    });
    let rows: Vec<_> = all.skip(next).take(request.selection.page_rows as usize + 1).collect();
    AnalyticalReadPage { response_bytes: serde_json::to_vec(&rows).unwrap().len(), rows }
}

fn incident(range: &str, row: &Values) -> Reading {
    let lifecycle: DiagnosticLifecycle = serde_json::from_value(row["Lifecycle"].clone()).unwrap();
    let seen = ["NativeFirstSeenAt", "NativeLastSeenAt"].map(|column| text(row, column));
    let revision = serde_json::from_value(row["Revision"].clone()).unwrap();
    Reading {
        revision: Some(revision),
        answer: answer(DerivedAnswerKind::Incident, range, row, seen, !lifecycle.has_ended()),
    }
}

fn finding(range: &str, row: &Values) -> Reading {
    let seen = ["OriginalObservedFrom", "OriginalObservedUntil"].map(|column| text(row, column));
    let is_open = row["Inactive"] != json!(true);
    Reading { revision: None, answer: answer(DerivedAnswerKind::Finding, range, row, seen, is_open) }
}

/// Names the analysis by its range, because the list is one of ranges.
fn answer(kind: DerivedAnswerKind, range: &str, row: &Values, seen: [&str; 2], is_open: bool) -> RankedAnswer {
    let [seen_from, seen_until] = seen.map(|at| UtcInstant::parse(at).unwrap());
    RankedAnswer {
        kind,
        case_id: text(row, "CaseId").into(),
        analysis_id: range.into(),
        title: String::new(),
        headline: None,
        statement: None,
        status: DerivedAttributionStatus::Unestablished,
        confidence: Confidence::Low,
        score: row["Score"].as_f64().unwrap(),
        action: None,
        is_open,
        seen_from,
        seen_until,
        readings: 1,
    }
}

/// `None` if the publication doesn't say when.
fn touches(values: &Values, clock: &str, touch: impl Fn(DateTime<Utc>, DateTime<Utc>) -> bool) -> Option<bool> {
    let bound = |end: &str| time(values, &format!("{clock}{end}"));
    Some(touch(bound("From")?, bound("Until")?))
}

fn time(values: &Values, column: &str) -> Option<DateTime<Utc>> {
    values[column].as_str().map(at)
}

fn at(text: &str) -> DateTime<Utc> {
    parse_utc_instant(text).unwrap()
}

fn text<'a>(values: &'a Values, column: &str) -> &'a str {
    values[column].as_str().unwrap()
}
