use super::{NativeDetail, ReportSection, SectionSet, SharedDetail};
use culprit_model::{LocalizedText, SectionProvenance, SourceId, SourceOutcome, SourceState, UtcInstant, message};
use serde_json::{Value, json};

fn counters(state: SourceState, reason: LocalizedText) -> ReportSection {
    let source = SourceOutcome {
        source: SourceId::parse(crate::source_id::PERFORMANCE_COUNTERS).unwrap(),
        state,
        reason: Some(reason),
    };
    let report = crate::analysis::counter_ratios::explain(&[], Some(&source), true).unwrap();
    SharedDetail::CounterRatios(Box::new(report)).bind(origin()).unwrap()
}

fn origin() -> SectionProvenance {
    SectionProvenance {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        scan_id: None,
        database: None,
        taken_at: UtcInstant::parse("2026-03-01T10:00:00Z").unwrap(),
    }
}

fn reload(saved: Value) -> culprit_model::Result<SectionSet> {
    let section: ReportSection = serde_json::from_value(saved).unwrap();
    let mut sections = SectionSet::default();
    sections.insert(section)?;
    Ok(sections)
}

#[test]
fn a_typed_detail_title_is_bound_and_checked_across_display_only_replay() {
    let selected = culprit_portable_roster::builtin_roster().resolve(&origin().engine).unwrap();
    let owner = culprit_model::engine_access::EngineAccess::admitted(selected);
    let tasks = crate::analysis::task_space::explain(&[], None, owner).unwrap();
    let report = NativeDetail::TaskSpace(Box::new(tasks)).bind(origin()).unwrap();
    let title = message!("view.task_space.title");
    assert_eq!(report.header().title.source(), Some(&title));
    let mut saved = serde_json::to_value(report).unwrap();
    let restored = reload(saved.clone()).unwrap();
    assert_eq!(restored.iter().next().unwrap().header().title.source(), Some(&title));
    saved["detail"]["body"]["title"] = json!("foreign title");
    assert!(reload(saved).is_err());
}

#[test]
fn recorded_source_reasons_survive_display_only_detail_replay() {
    let reason = message!("view.performance_counters.summary.unavailable");
    for state in [SourceState::Partial, SourceState::Unavailable] {
        let saved = serde_json::to_value(counters(state, reason.clone().into())).unwrap();
        assert_eq!(saved["detail"]["body"]["source_reason"], reason.render());
        let restored = reload(saved).unwrap();
        let header = restored.iter().next().unwrap().header();
        let recorded =
            if state == SourceState::Partial { &header.limitations[0] } else { &header.unavailable_reasons[0].message };
        assert_eq!(recorded.source(), Some(&reason));
        assert_eq!(recorded.text(), reason.render());
        let shown = restored.counter_ratios().unwrap().source_reason.as_ref().unwrap();
        assert!(shown.source().is_none());
    }
}

#[test]
fn coverage_rejects_stale_words_hidden_arguments_and_mismatched_metadata() {
    let reason = message!("view.performance_counters.summary.unavailable");
    let saved = serde_json::to_value(counters(SourceState::Unavailable, reason.into())).unwrap();
    let mut wording = saved.clone();
    wording["detail"]["body"]["source_reason"] = json!("foreign words");
    let mut hidden = saved.clone();
    hidden["header"]["unavailable_reasons"][0]["message"]["source"]["arguments"]["unexpected"] =
        json!({"kind": "text", "value": "hidden-argument"});
    let mut owner = saved;
    owner["header"]["unavailable_reasons"][0]["source"] = json!("foreign source");
    for forged in [wording, hidden, owner] {
        assert!(reload(forged).is_err());
    }
}

#[test]
fn a_native_reason_with_identical_words_never_gains_a_catalog_recipe() {
    let displayed = message!("view.performance_counters.summary.unavailable").render();
    let raw = counters(SourceState::Unavailable, LocalizedText::raw(&displayed));
    let restored = reload(serde_json::to_value(raw).unwrap()).unwrap();
    let reason = &restored.iter().next().unwrap().header().unavailable_reasons[0].message;
    assert_eq!(reason.text(), displayed);
    assert!(reason.source().is_none());
}
