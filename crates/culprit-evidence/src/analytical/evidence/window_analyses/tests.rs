use super::{CountedWindow, decode, page};
use crate::analytical::evidence::CollectedEvidenceMetrics;
use culprit_model::plan::digest;
use culprit_protocol::derived_diagnosis::DerivedAnswerKind;
use serde_json::{Value, json};

/// As both warehouses send it: a list of texts, and each text is a list of five texts.
fn row(analysis: &str, whole: [u32; 3], cases_until: u32, held: &[[&str; 5]]) -> Vec<Value> {
    let held: Vec<_> = held.iter().map(|case| json!(case).to_string()).collect();
    let [cases, analyses, unread] = whole;
    let id = digest(analysis.as_bytes());
    vec![json!(id), json!(cases), json!(analyses), json!(unread), json!(cases_until), json!(json!(held).to_string())]
}

const DEADLOCK: [&str; 5] =
    ["incident", "deadlock:1", "2026-12-24T09:10:00.0000000Z", "2026-12-24T09:12:30.123456789Z", "3"];
const SPILL: [&str; 5] = ["finding", "temp-spill:7", "2026-12-24T09:00:00Z", "2026-12-24T09:55:00Z", "12"];

#[test]
fn a_page_says_which_cases_it_has_and_how_many_the_whole_window_has() {
    let first = decode(&row("a", [5, 200, 1], 2, &[DEADLOCK, SPILL])).unwrap();
    let (counted, listed) = &first;
    assert_eq!(*counted, CountedWindow { cases: 5, analyses: 200, unread: 1 });
    assert_eq!((listed.cases_before(), listed.cases_until), (0, 2));
    let [deadlock, spill] = &listed.cases[..] else { panic!("two cases") };
    assert_eq!((deadlock.kind, deadlock.readings), (DerivedAnswerKind::Incident, 3));
    assert_eq!(deadlock.seen_until.canonical(), "2026-12-24T09:12:30.123456789Z");
    assert_eq!((spill.kind, spill.case_id.as_str()), (DerivedAnswerKind::Finding, "temp-spill:7"));

    let second = decode(&row("b", [5, 200, 1], 3, &[SPILL])).unwrap();
    assert_eq!(second.1.cases_before(), 2);
    let both = page(vec![first.clone(), second.clone()], 1, CollectedEvidenceMetrics::default()).unwrap();
    assert!(both.has_more && both.listed == [first.1.clone()]);
    assert_eq!((both.counted, both.charged_candidate_rows), (first.0, 2));
    assert!(!page(vec![first, second], 2, CollectedEvidenceMetrics::default()).unwrap().has_more);

    let nobody = page(vec![], 1, CollectedEvidenceMetrics::default()).unwrap();
    assert_eq!(nobody.counted.analyses, 0, "no row means that nobody looked");
}

#[test]
fn a_list_that_contradicts_itself_is_refused() {
    let refused = [
        row("a", [5, 200, 1], 6, &[SPILL]),
        row("a", [5, 200, 1], 0, &[SPILL]),
        row("a", [5, 200, 201], 1, &[SPILL]),
        row("a", [5, 200, 1], 1, &[["change", "x", SPILL[2], SPILL[3], "1"]]),
        row("a", [5, 200, 1], 1, &[["finding", "x", "yesterday", SPILL[3], "1"]]),
        row("a", [5, 200, 1], 1, &[SPILL])[..5].to_vec(),
    ];
    for row in refused {
        assert!(decode(&row).is_err(), "{row:?}");
    }
    let mut unknown = row("a", [5, 200, 1], 1, &[SPILL]);
    unknown[0] = json!("not a range");
    assert!(decode(&unknown).is_err());
    let rows = [[5, 200, 1], [6, 200, 1]].map(|whole| decode(&row("a", whole, 1, &[SPILL])).unwrap());
    assert!(page(rows.into(), 2, CollectedEvidenceMetrics::default()).is_err(), "two totals for one window");
}
