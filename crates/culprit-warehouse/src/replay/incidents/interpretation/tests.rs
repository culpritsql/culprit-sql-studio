use super::*;

#[path = "../../../../../../tests/support/analyses_of_a_revision.rs"]
mod cases;

fn day(day: i64) -> DateTime<Utc> {
    DateTime::UNIX_EPOCH + chrono::Duration::days(day)
}

/// The incidents that are left and what is said about them. The text of an incident is what its analysis said.
fn read(incidents: &[(&str, &str, &str)], analyses: &[Analysis<'_>]) -> (Vec<Key>, Vec<IncidentInterpretation>) {
    let incidents = incidents
        .iter()
        .map(|(analysis, revision, said)| (((*analysis).to_owned(), (*revision).to_owned()), *said))
        .collect::<BTreeMap<_, _>>();
    let analyses = analyses.iter().map(|analysis| (analysis.id, *analysis)).collect();
    let choice = choose(&incidents, &analyses, |left, right| left == right).unwrap();
    let shown = incidents.into_keys().filter(|key| !choice.hidden.contains(key)).collect();
    (shown, choice.interpretations)
}

/// The views sort by these columns, and the reader by the order of [`Analysis`].
#[test]
fn the_views_sort_the_analyses_of_a_revision_as_the_reader_does() {
    use culprit_evidence::analytical::ranked_answers::SHOWN_FIRST;
    use std::cmp::Ordering;
    let mut analyses = Vec::new();
    for by_current_rules in [false, true] {
        for recorded_at in [day(1), day(2)] {
            analyses.extend(["a", "b"].map(|id| Analysis {
                by_current_rules,
                recorded_at,
                id,
                rules_version: "rules",
            }));
        }
    }
    let by_columns = |one: &Analysis<'_>, other: &Analysis<'_>| {
        let compared = SHOWN_FIRST.split(',').map(|column| match column {
            "ConfiguredRules desc" => other.by_current_rules.cmp(&one.by_current_rules),
            "RecordedAt desc" => other.recorded_at.cmp(&one.recorded_at),
            "AnalysisId desc" => other.id.cmp(one.id),
            _ => panic!("{column} has no counterpart in the reader"),
        });
        compared.fold(Ordering::Equal, Ordering::then)
    };
    for one in &analyses {
        for other in &analyses {
            assert_eq!(by_columns(one, other), other.cmp(one), "{one:?} {other:?}");
        }
    }
}

#[test]
fn each_revision_is_shown_once_in_the_order_that_the_views_use_too() {
    for case in cases::CASES {
        let mut analyses = BTreeMap::new();
        let mut incidents = BTreeSet::new();
        for saved in case.saved {
            let (id, day) = (format!("{}-{}", saved.rules, saved.revision), day(saved.day));
            analyses.entry(id.clone()).and_modify(|(latest, _)| *latest = day.max(*latest)).or_insert((day, saved));
            incidents.insert((id, saved.revision.to_string()));
        }
        let analyses = analyses.iter().map(|(id, (recorded_at, saved))| Analysis {
            by_current_rules: saved.rules == cases::CURRENT,
            recorded_at: *recorded_at,
            id,
            rules_version: saved.rules,
        });
        let analyses = analyses.collect::<Vec<_>>();
        let incidents = incidents.iter().map(|(id, revision)| (id.as_str(), revision.as_str(), "the same"));
        let (shown, said) = read(&incidents.collect::<Vec<_>>(), &analyses);
        let mut found = shown.iter().map(|(id, revision)| {
            let analysis = analyses.iter().find(|analysis| analysis.id == id).unwrap();
            let entry = said.iter().find(|entry| entry.revision_id == *revision);
            assert!(entry.is_none_or(|entry| entry.analysis_id == *id), "{}", case.name);
            assert_eq!(entry.is_none_or(|entry| entry.by_current_rules), analysis.by_current_rules, "{}", case.name);
            (revision.clone(), analysis.rules_version, analysis.recorded_at, entry.map_or(0, |e| e.others.len()))
        });
        let expected = case
            .shown
            .iter()
            .map(|shown| (shown.revision.to_string(), shown.rules, day(shown.day), shown.other_analyses as usize));
        let mut found = found.by_ref().collect::<Vec<_>>();
        found.sort();
        assert_eq!(found, expected.collect::<Vec<_>>(), "{}", case.name);
    }
}

#[test]
fn the_entry_names_the_other_analyses_and_whether_they_disagree() {
    let analysis = |id, rules_version, current, at| Analysis {
        by_current_rules: current,
        recorded_at: day(at),
        id,
        rules_version,
    };
    let analyses =
        [analysis("a", "rules-3", true, 1), analysis("b", "rules-1", false, 2), analysis("c", "rules-2", false, 3)];
    let (shown, said) = read(&[("a", "one", "locks"), ("b", "one", "locks"), ("c", "one", "memory")], &analyses);
    assert_eq!(shown, [("a".to_owned(), "one".to_owned())]);
    let [entry] = said.as_slice() else { panic!("{said:?}") };
    assert_eq!((entry.analysis_id.as_str(), entry.rules_version.as_str()), ("a", "rules-3"));
    assert!(entry.by_current_rules && !entry.explanation.is_empty());
    let others = entry.others.iter().map(|other| (other.analysis_id.as_str(), other.same_result));
    assert_eq!(others.collect::<Vec<_>>(), [("c", false), ("b", true)]);
    assert_eq!(entry.others[0].rules_version, "rules-2");
    assert_eq!(entry.others[0].recorded_at, "1970-01-04T00:00:00Z");
}

#[test]
fn two_analyses_of_the_same_moment_have_an_order_too() {
    let analysis = |id| Analysis { by_current_rules: false, recorded_at: day(1), id, rules_version: "rules-1" };
    let (shown, _) = read(&[("a", "one", ""), ("b", "one", "")], &[analysis("a"), analysis("b")]);
    assert_eq!(shown, [("b".to_owned(), "one".to_owned())]);
}

#[test]
fn an_incident_without_its_analysis_is_an_error() {
    let incidents = BTreeMap::from([(("a".to_owned(), "one".to_owned()), "")]);
    assert!(choose(&incidents, &BTreeMap::new(), |left, right| left == right).is_err());
}
