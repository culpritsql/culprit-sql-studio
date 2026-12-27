use super::*;

fn configuration(list: SourceState, group: SourceState, required: &[Requirement<'_>]) -> CheckEvidence {
    let mut capture = fields();
    capture.settings.push(Setting {
        name: "planner".into(),
        value: "on".into(),
        default_value: None,
        scope: "database".into(),
    });
    capture.sources.extend([
        outcome(sources::SETTINGS, list, Some("settings incomplete")),
        outcome("engine-costs", group, Some("costs denied")),
        outcome("engine-planner", SourceState::Collected, None),
    ]);
    let policy =
        EvidencePolicy { settings_sources: &[("engine-costs", NeededBy::Group(&["cost"]))], ..Default::default() };
    assess_with(
        required,
        &assemble(capture),
        EngineAccess::admitted(profile::engine()),
        &EngineEvidence::declared(policy),
        Beside::default(),
    )
}

#[test]
fn a_named_gap_in_a_partial_list_leaves_only_that_groups_findings_open() {
    let assess = |required: &[Requirement<'_>]| configuration(SourceState::Partial, SourceState::Unavailable, required);
    let whole = [Requirement::Settings, Requirement::ConfigurationApplicability];
    let CheckEvidence::AllBut { findings, reason } = assess(&whole) else { panic!("one missing group") };
    assert_eq!(findings.iter().map(|finding| finding.as_str()).collect::<Vec<_>>(), ["config:cost"]);
    assert_eq!(reason.text(), "costs denied");
    let group = |name| assess(&[Requirement::SettingsGroup(name)]);
    assert!(matches!(group("engine-planner"), CheckEvidence::Available));
    assert!(matches!(group("engine-costs"), CheckEvidence::Insufficient(why) if why.text() == "costs denied"));
    assert!(matches!(group("unrecorded"), CheckEvidence::Insufficient(why) if why.text() == "settings incomplete"));
}

#[test]
fn a_read_group_cannot_explain_why_the_list_is_incomplete() {
    let assess = |list, required: &[Requirement<'_>]| configuration(list, SourceState::Collected, required);
    assert!(matches!(assess(SourceState::Partial, &[Requirement::Settings]), CheckEvidence::Insufficient(_)));
    let planner = [Requirement::SettingsGroup("engine-planner")];
    assert!(matches!(assess(SourceState::Unavailable, &planner), CheckEvidence::Insufficient(_)));
    assert!(matches!(assess(SourceState::Partial, &planner), CheckEvidence::Available));
}

#[test]
fn contended_time_takes_twenty_observed_hours_to_say_anything_about_a_day() {
    let assess = |hours| {
        let fixture = ScanFixture::healthy().query("q", "SELECT 1", |_| {}).contended(hours, 1_000.0, vec![]).admit();
        let requirements = [Requirement::Query(QueryMeasure::ContendedTime)];
        assess_in(&requirements, fixture.base(), EngineAccess::admitted(fixture.engine()))
    };
    assert!(matches!(assess(19), CheckEvidence::Insufficient(_)));
    assert!(matches!(assess(20), CheckEvidence::Available));
}

#[test]
fn reading_histograms_does_not_judge_queries_whose_plans_were_missing() {
    let mut planned = query("planned");
    planned.plan = Some(portable_plan());
    let mut capture = fields();
    capture.workload = Some(workload(vec![planned, query("unknown")]));
    capture.histograms = Some(Vec::new());
    let requirements = [Requirement::Query(QueryMeasure::Histograms)];
    let evidence = assess_in(&requirements, &assemble(capture), EngineAccess::admitted(profile::engine()));
    assert!(matches!(evidence, CheckEvidence::Queries { assessed, reason: Some(_) } if assessed == ["planned"]));
}
