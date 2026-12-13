use super::{ReportSection, SectionSet, SharedDetail};
use culprit_model::{LocalizedText, SectionProvenance, SourceId, SourceOutcome, SourceState, UtcInstant, message};
use serde_json::{Value, json};

fn counters(state: SourceState, reason: LocalizedText) -> ReportSection {
    let source = SourceOutcome {
        source: SourceId::parse(crate::source_id::PERFORMANCE_COUNTERS).unwrap(),
        state,
        reason: Some(reason),
    };
    let report = crate::analysis::counter_ratios::explain(&[], Some(&source), true).unwrap();
    let origin = SectionProvenance {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        scan_id: None,
        database: None,
        taken_at: UtcInstant::parse("2026-03-01T10:00:00Z").unwrap(),
    };
    SharedDetail::CounterRatios(Box::new(report)).bind(origin).unwrap()
}

fn reload(saved: Value) -> culprit_model::Result<SectionSet> {
    let section: ReportSection = serde_json::from_value(saved).unwrap();
    let mut sections = SectionSet::default();
    sections.insert(section)?;
    Ok(sections)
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
