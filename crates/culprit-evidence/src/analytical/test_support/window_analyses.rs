//! What a warehouse answers when it is asked which analyses answer a window. It ranks with the rule itself, so a test of
//! the product's read sees the order that the stores have in their own language.
use crate::analytical::{
    evidence::{PublishedResourceContent, PublishedResourceQuery},
    ranked_answers::{AnalysisRank, Basis, JudgedAnalysis, OPEN_WITHOUT_NEWS_DAYS, Reading, worst_first},
    read_store::AnalyticalReadPage,
};
use chrono::{DateTime, Utc};
use culprit_model::{UtcInstant, derived_diagnosis::DerivedAttributionStatus, finding::Confidence, parse_utc_instant};
use culprit_protocol::{
    DiagnosticLifecycle, TelemetryStream, batch_id,
    derived_diagnosis::{DerivedAnswerKind, DerivedDiagnosisDescription, RankedAnswer},
    is_in_window,
};
use serde_json::{Map, Value, json};
use std::{cmp::Reverse, collections::BTreeMap};

type Values = Map<String, Value>;
const DERIVED: [TelemetryStream; 3] =
    [TelemetryStream::DerivedIncidents, TelemetryStream::DerivedFindings, TelemetryStream::DerivedChanges];

/// `published` are the publications of the database of the request and of its servers, and `rows` gives the rows of a batch.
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
            let description = values["SourceDescription"]["observation"]["data"].clone();
            let description: DerivedDiagnosisDescription = serde_json::from_value(description).unwrap();
            let rows = DERIVED.map(|stream| rows(&batch_id(text(values, "ObservationId"), stream).unwrap(), stream));
            (*values, description, rows)
        })
        .collect();
    let judge = |description| JudgedAnalysis::of(description, request.rules.made(description)).unwrap();
    let judged: Vec<_> = analyses.iter().map(|(_, description, _)| judge(description)).collect();
    let mut deliveries = BTreeMap::<&str, (AnalysisRank<'_>, Reverse<&str>)>::new();
    let mut revisions = BTreeMap::new();
    let mut findings = vec![];
    for ((values, _, [incidents, found, _]), analysis) in analyses.iter().zip(&judged) {
        let place = (analysis.rank, Reverse(text(values, "RangeId")));
        let delivery = deliveries.entry(analysis.rank.id).or_insert(place);
        *delivery = (*delivery).max(place);
        // Of several analyses of one revision only the first counts.
        for row in incidents {
            let first = revisions.entry((text(row, "CaseId"), row["Revision"].to_string())).or_insert((place, row));
            if first.0 < place {
                *first = (place, row);
            }
        }
        findings.extend(found.iter().map(finding));
    }
    let incidents = revisions.into_values().map(|(_, row)| incident(row));
    let ranked = worst_first(judged, incidents.chain(findings), window).unwrap();
    let mut held = BTreeMap::<&str, (usize, Vec<String>)>::new();
    for (rank, case) in ranked.worst.iter().enumerate() {
        let kind = serde_json::to_value(case.kind).unwrap();
        let (from, until) = (case.seen_from.canonical(), case.seen_until.canonical());
        let case_text = json!([kind, case.case_id, from, until, case.readings.to_string()]).to_string();
        let (_, Reverse(range)) = deliveries[case.analysis_id.as_str()];
        held.entry(range).or_insert((rank, vec![])).1.push(case_text);
    }

    let database = request.database.as_ref().unwrap().key();
    let (mut listed, mut analyzed, mut own, mut unread) = (vec![], 0, 0, 0);
    for (values, description, rows) in &analyses {
        let range = text(values, "RangeId");
        let read = |id: &&str| description.inputs.iter().any(|input| input.capture.capture.observation_id == **id);
        let has_looked = time(values, "CollectedUntil").is_some_and(|collected| collected >= from)
            && (touches(values, "Observed", |start, end| is_in_window([&start, &end], [&from, &until]))
                .unwrap_or(true)
                || histories.iter().any(read));
        let counts = description.counts;
        let announced = [counts.incidents, counts.findings, counts.changes].map(u64::from).iter().sum::<u64>();
        let stored = rows.iter().map(Vec::len).sum::<usize>() as u64;
        analyzed += u32::from(has_looked);
        own += u32::from(has_looked && text(values, "DatabaseSelector") == database);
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
            json!(own),
            json!(unread),
            json!(cases_until),
            json!(serde_json::to_string(cases).unwrap()),
        ]
    });
    let rows: Vec<_> = all.skip(next).take(request.selection.page_rows as usize + 1).collect();
    AnalyticalReadPage { response_bytes: serde_json::to_vec(&rows).unwrap().len(), rows }
}

fn incident(row: &Values) -> Reading {
    let lifecycle: DiagnosticLifecycle = serde_json::from_value(row["Lifecycle"].clone()).unwrap();
    let seen = ["NativeFirstSeenAt", "NativeLastSeenAt"].map(|column| text(row, column));
    let revision = serde_json::from_value(row["Revision"].clone()).unwrap();
    Reading {
        basis: Basis::Revision(revision),
        answer: answer(DerivedAnswerKind::Incident, row, seen, !lifecycle.has_ended()),
    }
}

fn finding(row: &Values) -> Reading {
    let seen = ["OriginalObservedFrom", "OriginalObservedUntil"].map(|column| text(row, column));
    let is_open = row["Inactive"] != json!(true);
    let basis = Basis::Check(text(row, "CheckId").into());
    Reading { basis, answer: answer(DerivedAnswerKind::Finding, row, seen, is_open) }
}

fn answer(kind: DerivedAnswerKind, row: &Values, seen: [&str; 2], is_open: bool) -> RankedAnswer {
    let [seen_from, seen_until] = seen.map(|at| UtcInstant::parse(at).unwrap());
    RankedAnswer {
        kind,
        case_id: text(row, "CaseId").into(),
        analysis_id: text(row, "AnalysisId").into(),
        title: String::new(),
        headline: None,
        statements: None,
        status: DerivedAttributionStatus::Unestablished,
        confidence: Confidence::Low,
        score: row["Score"].as_f64().unwrap(),
        action: None,
        is_open,
        moments: None,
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

pub(super) fn time(values: &Values, column: &str) -> Option<DateTime<Utc>> {
    values[column].as_str().map(at)
}

pub(super) fn at(text: &str) -> DateTime<Utc> {
    parse_utc_instant(text).unwrap()
}

pub(super) fn text<'a>(values: &'a Values, column: &str) -> &'a str {
    values[column].as_str().unwrap()
}
