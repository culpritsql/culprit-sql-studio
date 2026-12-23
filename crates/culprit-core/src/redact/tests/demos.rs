//! What the findings of the demo scans tell someone they are shared with.

use std::collections::BTreeSet;

use culprit_check_kit::test_support::{unsorted_arguments, without_a_recipe};
use culprit_model::i18n::{Message, MessageValue, languages, scope};
use culprit_model::redact::redact_message_with;
use culprit_portable_roster::builtin_roster;

use super::{redact_finding_in, stamp_snapshot_for_test};
use crate::analysis::analyze_admitted;
use crate::{Finding, Report, ResolvedSnapshot, SnapshotDraft};

/// What sharing the demo scans still hides from the words of their findings: the check, the argument or the whole
/// text, and why. The list only gets shorter.
const STILL_HIDDEN: &[(&str, &str, &str)] = &[
    ("deadlocks", "summary: \"…\"", "the engine's note about its counter is saved as text, without a recipe"),
    ("filtered-scan", "predicate", "a plan's condition can hold a value from the query"),
    ("heavy-query", "object", "a plan reads a chunk of a Timescale table, which the scan's catalog doesn't hold"),
    ("plan-insights", "predicate", "a join's condition can hold a value from the query"),
    ("plan-warnings", "expression", "a plan's expression can hold a value from the query"),
    ("plan-warnings", "parameters", "a plan's parameters can hold values"),
    ("replica-lag", "name", "the scan's catalog doesn't hold replication slots"),
];

/// The findings of each demo scan and of the scan in each demo report, worded now.
fn demos() -> Vec<(String, Report)> {
    let fixtures = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures")).unwrap();
    let mut demos: Vec<_> = fixtures
        .map(|file| file.unwrap().path())
        .filter(|path| [".report.json", "-demo.json"].iter().any(|end| path.to_str().unwrap().ends_with(end)))
        .map(|path| {
            let mut saved: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let snapshot = saved.get_mut("snapshot").map(serde_json::Value::take).unwrap_or(saved);
            let mut snapshot: SnapshotDraft = serde_json::from_value(snapshot).unwrap();
            stamp_snapshot_for_test(&mut snapshot);
            let owner = builtin_roster().require(&snapshot.server.engine).unwrap();
            let report = analyze_admitted(snapshot, &[], &builtin_roster(), owner).unwrap();
            (path.file_stem().unwrap().to_str().unwrap().to_owned(), report)
        })
        .collect();
    demos.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(demos.len() >= 12, "the demo scans moved");
    demos
}

/// Whether [`STILL_HIDDEN`] holds the whole text that `lost` starts with.
fn is_listed(check: &str, lost: &str) -> bool {
    let field = |what: &'static str| what.strip_suffix("\"…\"");
    STILL_HIDDEN.iter().any(|(of, what, _)| *of == check && field(what).is_some_and(|field| lost.starts_with(field)))
}

/// A shared copy withholds an argument without a type or a sorted name, and a text without a recipe.
#[test]
fn every_text_of_a_demo_finding_has_a_recipe_with_sorted_arguments() {
    let lost: Vec<_> = demos()
        .iter()
        .flat_map(|(demo, report)| report.findings.iter().map(move |finding| (demo, report, finding)))
        .flat_map(|(demo, report, finding)| {
            let queries = report.snapshot.workload.iter().flat_map(|workload| &workload.queries);
            let ids: BTreeSet<_> =
                queries.flat_map(|query| query.plans.iter().map(|plan| &plan.id).chain([&query.id])).cloned().collect();
            let messages = &finding.facts.base.messages;
            let mut lost = unsorted_arguments(messages, |text| ids.contains(text));
            lost.extend(without_a_recipe(&finding.base, messages));
            lost.retain(|lost| !is_listed(finding.check.as_str(), lost));
            lost.into_iter().map(move |lost| format!("{demo} {}: {lost}", finding.id))
        })
        .collect();
    assert!(lost.is_empty(), "{}", lost.join("\n"));
}

fn shared(report: &Report) -> Vec<Finding> {
    let roster = builtin_roster();
    let snapshot = ResolvedSnapshot::resolve(&report.snapshot, &roster).unwrap();
    report.findings.iter().map(|finding| redact_finding_in(finding, &snapshot).unwrap()).collect()
}

/// The texts and arguments that say `…` in the shared copy of a finding.
fn hidden(finding: &Finding) -> BTreeSet<String> {
    let messages = &finding.facts.base.messages;
    let mut hidden: BTreeSet<_> =
        without_a_recipe(&finding.base, messages).into_iter().filter(|text| text.ends_with("\"…\"")).collect();
    let metrics = finding.metrics.iter().filter(|metric| metric.text.as_deref() == Some("…"));
    hidden.extend(metrics.map(|metric| format!("metric {}", metric.key)));
    hidden.extend((finding.subject.name == "…").then(|| "subject".to_owned()));
    let texts = messages.metric_texts.values().filter_map(|value| match value {
        MessageValue::Message(message) => Some(&**message),
        _ => None,
    });
    let own = [&messages.title, &messages.summary, &messages.fix_summary].into_iter().flatten();
    for recipe in own.chain(&messages.verify).chain(&messages.other).chain(texts) {
        redact_message_with(&mut Message::clone(recipe), &mut |role, value| {
            if value.contains('…') && !value.starts_with("….") {
                hidden.insert(role.to_owned());
            }
            value.to_owned()
        });
    }
    hidden
}

#[test]
fn sharing_the_demos_hides_only_the_listed_words_of_a_finding() {
    let hidden: BTreeSet<_> = demos()
        .iter()
        .flat_map(|(_, report)| shared(report))
        .flat_map(|finding| hidden(&finding).into_iter().map(move |what| (finding.check.to_string(), what)))
        .collect();
    let listed = STILL_HIDDEN.iter().map(|(check, what, _)| ((*check).to_owned(), (*what).to_owned())).collect();
    assert_eq!(hidden, listed);
}

/// The recorder marks what it recorded with two characters that no text holds. They never reach a reader.
#[test]
fn no_language_leaves_a_mark_of_the_recorder_in_a_report() {
    for language in languages() {
        scope(&language.code, || {
            for (demo, report) in demos() {
                for said in [serde_json::to_string(&report).unwrap(), serde_json::to_string(&shared(&report)).unwrap()]
                {
                    assert!(!said.contains(['\u{fdd0}', '\u{fdd1}']), "{demo} in {}", language.code);
                }
            }
        });
    }
}
