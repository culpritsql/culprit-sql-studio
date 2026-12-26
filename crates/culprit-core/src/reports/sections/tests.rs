use super::{EngineReport, ReportSection, SectionSet, SharedDetail};
use culprit_model::{LocalizedText, SectionProvenance, SourceId, SourceOutcome, SourceState, UtcInstant, message};
use culprit_mssql::own_reports::MssqlReport;
use serde_json::{Value, json};

mod names;
mod own_screens;

fn counters(state: SourceState, reason: LocalizedText) -> ReportSection {
    let source = SourceOutcome {
        source: SourceId::parse(culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id).unwrap(),
        state,
        reason: Some(reason),
    };
    let report = culprit_mssql::resources::performance::ratios::explain(&[], Some(&source), true).unwrap();
    EngineReport::from(MssqlReport::CounterRatios(Box::new(report))).bind(origin()).unwrap()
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

fn tasks() -> ReportSection {
    let selected = culprit_portable_roster::builtin_roster().resolve(&origin().engine).unwrap();
    let owner = culprit_model::engine_access::EngineAccess::admitted(selected);
    let tasks = culprit_mssql::request_work::task_space::report::explain::<crate::telemetry::ActivityObservation>(
        &[],
        None,
        owner.grammar(),
    )
    .unwrap();
    EngineReport::from(MssqlReport::TaskSpace(Box::new(tasks))).bind(origin()).unwrap()
}

/// The title inside the saved report. It has to be there, or a test that forges it would forge nothing.
fn report_title(saved: &mut Value) -> &mut Value {
    saved.pointer_mut("/detail/report/body/title").expect("the report of tasks has a title")
}

#[test]
fn a_current_native_detail_requires_its_own_engine_when_bound_and_reopened() {
    let report = tasks();
    let mut saved = serde_json::to_value(&report).unwrap();
    reload(saved.clone()).unwrap();
    let ReportSection::Engine { detail, .. } = report else { panic!() };
    let other = SectionProvenance { engine: culprit_portable_roster::engine_ids::MYSQL, ..origin() };
    assert!(detail.bind(other.clone()).is_err());
    saved["header"]["provenance"] = json!(other);
    assert!(reload(saved).is_err());
}

#[test]
fn a_typed_detail_title_is_bound_and_checked_across_display_only_replay() {
    let report = tasks();
    let title = message!("view.task_space.title");
    assert_eq!(report.header().title.source(), Some(&title));
    let mut saved = serde_json::to_value(report).unwrap();
    let restored = reload(saved.clone()).unwrap();
    assert_eq!(restored.iter().next().unwrap().header().title.source(), Some(&title));
    *report_title(&mut saved) = json!("foreign title");
    assert!(reload(saved).is_err());
}

#[test]
fn a_foreign_registered_title_cannot_replace_both_the_body_and_header() {
    let mut wire = serde_json::to_value(tasks()).unwrap();
    let foreign = message!("view.counter_ratios.title");
    wire["header"]["title"] = serde_json::to_value(LocalizedText::new(foreign.clone())).unwrap();
    *report_title(&mut wire) = json!(foreign.render());
    assert!(reload(wire).is_err());
}

#[test]
fn a_display_only_title_cannot_silently_change_the_declared_subject() {
    let mut wire = serde_json::to_value(tasks()).unwrap();
    let forged = "unverified-title";
    wire["header"]["title"] = json!({"text": forged});
    *report_title(&mut wire) = json!(forged);
    assert!(reload(wire).is_err());
}

#[test]
fn a_title_cannot_gain_an_identity_argument_or_a_foreign_source() {
    let wire = serde_json::to_value(tasks()).unwrap();
    let mut hidden = wire.clone();
    hidden["header"]["title"]["source"]["arguments"]["identity"] =
        json!({"kind": "text", "value": "private-server-canary"});
    let mut foreign = wire;
    foreign["header"]["title"]["source"] = serde_json::to_value(message!("view.counter_ratios.title")).unwrap();
    for forged in [hidden, foreign] {
        assert!(reload(forged).is_err());
    }
}

#[test]
fn a_saved_declared_section_requires_its_recorded_title_even_if_the_words_match() {
    let source = LocalizedText::engine("original native wording");
    let mut saved = serde_json::to_value(counters(SourceState::Partial, source)).unwrap();
    let reloaded = reload(saved.clone()).unwrap();
    let section = reloaded.iter().next().unwrap();
    assert_eq!(serde_json::to_value(section).unwrap(), saved);
    assert!(saved["header"]["title"].as_object_mut().unwrap().remove("source").is_some());
    assert!(reload(saved).is_err());
}

#[test]
fn repeated_historical_sources_keep_their_own_title_and_message_positions() {
    use culprit_mssql_portable::reports::performance::PerformanceCounterPopulation;
    let first = message!("view.performance_counters.summary.unavailable");
    let second = message!("view.performance_counters.invalid");
    let reports = vec![
        culprit_mssql::resources::performance::report::unavailable(PerformanceCounterPopulation::SharedServer, &first),
        culprit_mssql::resources::performance::report::unavailable(
            PerformanceCounterPopulation::SelectedDatabase,
            &second,
        ),
    ];
    let section = EngineReport::from(MssqlReport::PerformanceCounters(reports)).bind(origin()).unwrap();
    let mut wire = serde_json::to_value(section).unwrap();
    let restored = reload(wire.clone()).unwrap();
    let header = restored.iter().next().unwrap().header();
    assert_eq!(header.title.source(), Some(&message!("view.performance_counters.title")));
    let reasons = &header.unavailable_reasons;
    assert_eq!(reasons.len(), 2);
    assert_eq!(reasons[0].source, reasons[1].source);
    assert_eq!(reasons[0].message.source(), Some(&first));
    assert_eq!(reasons[1].message.source(), Some(&second));
    let mut different_title = wire.clone();
    let bodies = &mut different_title["detail"]["report"]["body"];
    assert_eq!(bodies[1]["title"], header.title.text());
    bodies[1]["title"] = json!(message!("view.task_space.title").render());
    assert!(reload(different_title).is_err());

    wire["header"]["unavailable_reasons"].as_array_mut().unwrap().reverse();
    assert!(reload(wire).is_err());
}

#[test]
fn copied_coverage_reasons_reject_identical_stale_words_and_hidden_arguments() {
    let source = SourceOutcome {
        source: SourceId::parse("native-retainer-source").unwrap(),
        state: SourceState::Partial,
        reason: Some(message!("view.cleanup.limit.source_partial").into()),
    };
    let report = culprit_model::cleanup_report::CleanupReport {
        sources: vec![source],
        title: culprit_checks::views::cleanup::REPORT_TITLE.display(),
        summary: String::new(),
        limitations: vec![],
        boundaries: vec![],
        entries: vec![],
    };
    let section = SharedDetail::Cleanup(Box::new(report)).bind(origin()).unwrap();
    let saved = serde_json::to_value(section).unwrap();
    assert!(reload(saved.clone()).is_ok());
    for stale in [false, true] {
        let mut wire = saved.clone();
        let mut reason = wire["header"]["limitations"][0].clone();
        if stale {
            reason["text"] = json!("foreign words");
        } else {
            reason["source"]["arguments"]["unexpected"] = json!({"kind": "text", "value": "hidden-argument"});
        }
        wire["header"]["limitations"][0] = reason.clone();
        wire["detail"]["body"]["sources"][0]["reason"] = reason;
        assert!(reload(wire).is_err());
    }
}

#[test]
fn recorded_source_reasons_survive_display_only_detail_replay() {
    let reason = message!("view.performance_counters.summary.unavailable");
    for state in [SourceState::Partial, SourceState::Unavailable] {
        let saved = serde_json::to_value(counters(state, reason.clone().into())).unwrap();
        assert_eq!(saved["detail"]["report"]["body"]["source_reason"], reason.render());
        let restored = reload(saved).unwrap();
        let header = restored.iter().next().unwrap().header();
        let recorded =
            if state == SourceState::Partial { &header.limitations[0] } else { &header.unavailable_reasons[0].message };
        assert_eq!(recorded.source(), Some(&reason));
        assert_eq!(recorded.text(), reason.render());
        let Some(EngineReport::Mssql(MssqlReport::CounterRatios(shown))) = restored.engine_reports().next() else {
            panic!()
        };
        assert!(shown.source_reason.as_ref().unwrap().source().is_none());
    }
}

#[test]
fn coverage_rejects_stale_words_hidden_arguments_and_mismatched_metadata() {
    let reason = message!("view.performance_counters.summary.unavailable");
    let saved = serde_json::to_value(counters(SourceState::Unavailable, reason.into())).unwrap();
    let mut wording = saved.clone();
    wording["detail"]["report"]["body"]["source_reason"] = json!("foreign words");
    let mut hidden = saved.clone();
    hidden["header"]["unavailable_reasons"][0]["message"]["source"]["arguments"]["unexpected"] =
        json!({"kind": "text", "value": "hidden-argument"});
    let mut stale = saved.clone();
    stale["header"]["title"]["source"] = serde_json::to_value(message!("view.performance_counters.title")).unwrap();
    let mut owner = saved;
    owner["header"]["unavailable_reasons"][0]["source"] = json!("foreign source");
    for forged in [wording, hidden, stale, owner] {
        assert!(reload(forged).is_err());
    }
}

#[test]
fn a_native_reason_with_identical_words_never_gains_a_catalog_recipe() {
    let displayed = message!("view.performance_counters.summary.unavailable").render();
    let raw = counters(SourceState::Unavailable, LocalizedText::engine(&displayed));
    let restored = reload(serde_json::to_value(raw).unwrap()).unwrap();
    let reason = &restored.iter().next().unwrap().header().unavailable_reasons[0].message;
    assert_eq!(reason.text(), displayed);
    assert!(reason.source().is_none());
}
