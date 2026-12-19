//! Every integration test file in `tests/`, as a module of this one test binary: one link (and one scan of a fresh
//! binary) for all of them, where a binary per file relinks every one after each change. A new file in `tests/` is
//! listed here, or `every_test_file_is_listed` fails.

mod actionability;
mod actual_words;
mod brief;
mod bursts;
mod chatty;
mod check_support;
mod config_words;
mod counter_age;
mod dashboard;
mod dashboard_words;
mod deadlock_words;
mod evidence_contracts;
mod heap_tables;
mod index_advice;
mod index_false_flags;
mod index_words;
mod localization;
mod mariadb;
mod multi_tenant;
mod native_inputs;
mod old_versions;
mod one_off;
mod partitions;
mod pins;
mod plan_cache;
use crate::plan_fixture;
mod plan_insights;
mod plan_warnings;
mod plugin;
mod portable_scan;
mod pressure_config_maintenance;
mod provider_audit;
mod query_checks;
mod registry;
mod signal_false_flags;
mod signal_words;
mod sql_lint_words;
mod sqlite;
mod tuning_words;
mod view_words;
mod waits_words;

use crate::fixture_admission::granted_suggested;

/// The sample is a presentation document. Reclassify its recorded graph under its
/// owner and verify every projected SQL field before using it as typed evidence.
fn mssql_deadlock_sample() -> culprit_model::deadlock::DeadlockReport {
    use crate::fixture_admission::{fixture_engine, granted_advice};
    use culprit_model::deadlock::{Deadlock, DeadlockReport};
    use culprit_portable_roster::engine_ids::MSSQL;
    let mut sample: serde_json::Value =
        serde_json::from_str(include_str!("../../../../fixtures/deadlocks.sample.json")).unwrap();
    let graphs = std::mem::replace(&mut sample["mssql"]["deadlocks"], serde_json::json!([]));
    let mut report: DeadlockReport = serde_json::from_value(sample["mssql"].take()).unwrap();
    let owner = fixture_engine(MSSQL);
    for graph in graphs.as_array().unwrap() {
        let mut recorded = Deadlock::new(
            graph["source"].as_str().unwrap(),
            serde_json::from_value(graph["at"].clone()).unwrap(),
            serde_json::from_value(graph["processes"].clone()).unwrap(),
            serde_json::from_value(graph["resources"].clone()).unwrap(),
        );
        culprit_model::deadlock::classify_in(owner.spec(), &mut recorded);
        assert_eq!(graph["id"], recorded.id);
        assert_eq!(graph["pattern"], serde_json::json!(recorded.pattern));
        let fixes = graph["fixes"].as_array().unwrap();
        assert_eq!(fixes.len(), recorded.fixes.len());
        for (expected, actual) in fixes.iter().zip(&recorded.fixes) {
            assert_eq!(expected["sql"].as_str(), granted_advice(&MSSQL, actual.sql.as_ref()).as_deref());
        }
        report.deadlocks.push(recorded);
    }
    report
}

fn granted_fix(engine: &culprit_model::EngineId, finding: &culprit_core::Finding) -> Option<String> {
    granted_suggested(engine, finding.fix.as_ref()?.sql.as_ref())
}

/// Capture the original statement's policy fact before any SQL projection cuts its hints.
fn record_compilation_policy(engine: &culprit_model::EngineId, query: &mut culprit_core::QueryStat) {
    let owner = culprit_portable_roster::builtin_roster().require(engine).unwrap();
    query.recompile_on_execution =
        culprit_model::plan::DefinitionPayload::detect_recompile_on_execution(&query.text, owner.grammar());
}

/// Stand in for a file identity already stamped by the workspace on live intake.
fn fixture_file_token(name: &str) -> culprit_model::RedactionToken {
    let digest = culprit_model::plan::digest(name.as_bytes());
    culprit_model::RedactionToken::parse(&format!("redacted-{digest}")).unwrap()
}

/// Record `source`'s outcome in `s`, in place of any the scan recorded for it.
pub fn record(
    s: &mut culprit_core::SnapshotDraft,
    source: &str,
    state: culprit_model::coverage::SourceState,
    reason: Option<&str>,
) {
    s.sources.retain(|o| o.source != source);
    s.sources.push(culprit_model::coverage::SourceOutcome {
        source: culprit_model::SourceId::parse(source).unwrap(),
        state,
        reason: (reason.map(str::to_string)).map(culprit_model::LocalizedText::raw),
    });
}

/// Make `w` a window of the last `hours`: its length, and a start that agrees with its end (a window whose bounds and
/// length disagree has no length Culprit stands behind).
pub fn last_hours(w: &mut culprit_core::Workload, hours: f64) {
    use culprit_model::format::{epoch_seconds, iso_from_epoch};
    (w.windowed, w.window_hours) = (true, Some(hours));
    w.window_start = w.window_end.as_deref().and_then(epoch_seconds).map(|end| iso_from_epoch(end - hours * 3600.0));
}

/// Everything a finding says, one line each (title with its grade, summary, impact, metrics, query notes, fix, verify,
/// caveats): what a test pins word for word, so a check's English can't change when its words move to the catalog.
pub fn words(engine: &culprit_model::EngineId, f: &culprit_core::Finding) -> String {
    let mut out = vec![format!("{} · {:?} · {:?}", f.title, f.severity, f.confidence), f.summary.clone()];
    out.push(format!("impact: {}", f.impact.label));
    for m in &f.metrics {
        out.push(match &m.text {
            Some(text) => format!("metric: {}: {text}", m.label),
            None => format!("metric: {}", m.label),
        });
    }
    out.extend(f.queries.iter().filter_map(|q| q.note.as_ref().map(|n| format!("note: {n}"))));
    if let Some(fix) = &f.fix {
        out.push(format!("fix: {}", fix.summary));
        out.extend(granted_suggested(engine, fix.sql.as_ref()).map(|s| format!("sql: {s}")));
        out.extend(fix.cost.as_ref().map(|c| format!("cost: {c}")));
    }
    out.extend(f.verify.iter().map(|v| format!("verify: {v}")));
    out.extend(f.caveats.iter().map(|c| format!("caveat: {c}")));
    out.join("\n")
}

/// Change the captured value without replacing the native database scope with a server reading.
pub(crate) fn set_database_option(snapshot: &mut culprit_core::SnapshotDraft, name: &str, value: &str) {
    let option = snapshot.settings.iter_mut().find(|row| row.name == name).expect("recorded database option");
    assert_eq!(option.scope, "database", "{name}");
    option.value = value.to_owned();
}

/// What the built-in check `id` finds in `s` on its own, before the report refines its findings.
pub fn run(id: &str, s: &culprit_core::SnapshotDraft) -> Vec<culprit_core::Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&s.server.engine)).unwrap();
    run_with_roster(id, s, &roster)
}

/// Pin a built-in collector's refusal and the wording available to a collector
/// which explicitly supplies the missing family of evidence.
fn run_with_additional_support(
    id: &str,
    snapshot: &culprit_core::SnapshotDraft,
    support: fn(&mut culprit_model::CheckSupport) -> &mut bool,
) -> Vec<culprit_core::Finding> {
    let owner = crate::fixture_admission::fixture_engine(&snapshot.server.engine);
    let profile = owner.spec();
    let mut check_support = profile.check_support();
    assert!(!*support(&mut check_support), "the built-in profile already declares {id}");
    assert!(run(id, snapshot).is_empty(), "the built-in profile must decline {id}");
    *support(&mut check_support) = true;
    run_with_roster(id, snapshot, &roster_with_support(profile, check_support))
}

fn roster_with_support(
    profile: &'static culprit_model::Profile,
    check_support: culprit_model::CheckSupport,
) -> culprit_model::Roster {
    use culprit_model::{CapabilityProfile, EvidenceValues, Profile, RefusalKeys, Roster};
    let base = profile.capabilities;
    let capabilities = Box::leak(Box::new(CapabilityProfile {
        check_support,
        evidence_presentation: EvidenceValues { ..base.evidence_presentation },
        refusal_fallback: RefusalKeys { ..base.refusal_fallback },
        ..*base
    }));
    let collector: &'static Profile = Box::leak(Box::new(Profile { capabilities, ..*profile }));
    Roster::new([collector], &[profile.id]).unwrap()
}

fn run_with_roster(
    id: &str,
    s: &culprit_core::SnapshotDraft,
    roster: &culprit_model::Roster,
) -> Vec<culprit_core::Finding> {
    let owner = roster.require(&s.server.engine).unwrap();
    let engines = culprit_model::CheckEngines::Admitted(roster);
    culprit_core::analysis::all()
        .into_iter()
        .find(|check| check.info_in(engines).id == id)
        .expect("a built-in check")
        .run_in(s, culprit_model::engine_access::EngineAccess::admitted(owner), engines.plans())
        .unwrap()
}

/// A check's title and description, as `culprit checks` lists them.
pub fn info(check: &str) -> String {
    let roster = culprit_portable_roster::builtin_roster();
    let engines = culprit_model::CheckEngines::Admitted(&roster);
    let info = culprit_core::analysis::all()
        .into_iter()
        .map(|check| check.info_in(engines))
        .find(|info| info.id == check)
        .expect("a built-in check");
    format!("{}\n{}", info.title, info.description)
}

#[test]
fn every_test_file_is_listed() {
    let listed = include_str!("mod.rs");
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/check_analysis");
    for entry in std::fs::read_dir(&dir).expect("tests/") {
        let path = entry.expect("an entry").path();
        let Some(name) =
            path.file_stem().and_then(|n| n.to_str()).filter(|_| path.extension().is_some_and(|e| e == "rs"))
        else {
            continue;
        };
        if name != "mod" {
            assert!(
                listed.contains(&format!("\nmod {name};")),
                "tests/{name}.rs isn't listed in tests/all.rs: add `mod {name};`"
            );
        }
    }
}
