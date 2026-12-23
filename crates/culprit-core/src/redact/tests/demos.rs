//! What the findings of the demo scans tell someone they are shared with.

use std::collections::BTreeSet;

use culprit_check_kit::test_support::{unsorted_arguments, without_a_recipe};
use culprit_model::i18n::{Message, MessageValue, languages, scope};
use culprit_model::redact::redact_message_with;
use culprit_model::workload::QueryFamily;
use culprit_portable_roster::builtin_roster;

use super::{redact_finding_in, stamp_snapshot_for_test};
use crate::analysis::analyze_admitted;
use crate::{Finding, Report, ResolvedSnapshot, SnapshotDraft};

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

/// A shared copy withholds an argument without a type or a sorted name, and a text without a recipe.
#[test]
fn every_text_of_a_demo_finding_has_a_recipe_with_sorted_arguments() {
    let lost: Vec<_> = demos()
        .iter()
        .flat_map(|(demo, report)| report.findings.iter().map(move |finding| (demo, finding)))
        .flat_map(|(demo, finding)| {
            let messages = &finding.facts.base.messages;
            let mut lost = unsorted_arguments(messages);
            lost.extend(without_a_recipe(&finding.base, messages));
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
            if value == "…" {
                hidden.insert(role.to_owned());
            }
            value.to_owned()
        });
    }
    hidden
}

#[test]
fn sharing_the_demos_hides_no_words_of_a_finding() {
    let hidden: Vec<_> = demos()
        .iter()
        .flat_map(|(demo, report)| shared(report).into_iter().map(move |finding| (demo, finding)))
        .flat_map(|(demo, finding)| {
            hidden(&finding).into_iter().map(move |what| format!("{demo} {}: {what}", finding.id))
        })
        .collect();
    assert!(hidden.is_empty(), "{}", hidden.join("\n"));
}

/// A finding quotes how two copies of a statement declare their parameters. The saved text can be anything.
#[test]
fn a_shared_family_shows_what_its_copies_declare_and_no_other_text() {
    let roster = builtin_roster();
    let saved = include_str!("../../../../../fixtures/mssql-demo.report.json");
    let Report { mut snapshot, .. } = serde_json::from_str(saved).unwrap();
    let queries = &mut snapshot.workload.as_mut().unwrap().queries[..2];
    queries[1].text = queries[0].text.clone();
    queries[0].parameters = Some("@id varchar(3)".into());
    queries[1].parameters = Some("alice owes 4217".into());
    snapshot.query_families = vec![QueryFamily {
        key: "copies".into(),
        sample: queries[0].text.clone(),
        variants: 5_000.0,
        executions: 50_000.0,
        total_time_ms: 40_000.0,
        cached_bytes: None,
        query_ids: queries.iter().map(|query| query.id.clone()).collect(),
    }];
    stamp_snapshot_for_test(&mut snapshot);
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let report = analyze_admitted(snapshot, &[], &roster, owner).unwrap();
    let summary = |findings: &[Finding]| {
        let mut summaries = findings.iter().map(|finding| finding.summary.clone());
        summaries.find(|summary| summary.contains("declared differently")).unwrap()
    };
    assert!(summary(&report.findings).contains("alice owes 4217"));
    let shared = summary(&shared(&report));
    assert!(shared.contains("@id varchar(3)") && !shared.contains("alice"), "{shared}");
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
