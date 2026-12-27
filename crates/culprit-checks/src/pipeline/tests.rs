use super::*;
use culprit_check_kit::test_support::{ScanFixture, profile};
use culprit_model::{
    DatabaseIdentity, MissingCapability, NativeIdentity, ResetMarker,
    finding::{Category, Subject, SubjectKind},
    t,
    time::{MeasurementPeriod, MeasurementSource},
    waits::WaitStat,
    workload::{RuntimePopulation, RuntimePopulationMembership},
};

const WINDOW: MeasurementPeriod = MeasurementPeriod::Window { span: None, hours: Some(48.0), requested_minutes: None };

fn context(scope: MeasurementScope, period: MeasurementPeriod) -> MeasurementContext {
    MeasurementContext {
        database: DatabaseIdentity::server(profile::ID, "orders", "db.invalid", 1000, None),
        source: MeasurementSource::Named("fixture".into()),
        population: None,
        scope,
        period,
        reset: ResetMarker::Unknown,
    }
}

/// Statements of the whole server, or of another database, say nothing about this one.
#[test]
fn a_workload_is_kept_only_when_it_is_this_databases_own() {
    let decided = |scope, this_database| match evaluate_measurement_context(Some(context(scope, WINDOW)), this_database)
    {
        MeasurementDecision::DropWorkload(note) => Err(note.message.to_string()),
        MeasurementDecision::SetWindowHours(hours) => Ok(hours),
        MeasurementDecision::Unchanged => panic!("the scan says what it measured"),
    };
    assert_eq!(decided(MeasurementScope::Database, true), Ok(Some(48.0)));
    assert_eq!(decided(MeasurementScope::Server, true), Err(t!("pipeline.note.workload_not_isolated")));
    assert_eq!(decided(MeasurementScope::Database, false), Err(t!("pipeline.note.workload_of_another_database")));
    assert!(matches!(evaluate_measurement_context(None, false), MeasurementDecision::Unchanged));
}

fn populations(membership: RuntimePopulationMembership) -> RuntimePopulationCatalog {
    RuntimePopulationCatalog {
        source: "runtime".into(),
        membership,
        partitioned: true,
        requires_selection: false,
        populations: vec![RuntimePopulation {
            identity: NativeIdentity::new("one"),
            label: message!("health.label.signal_wait"),
        }],
    }
}

/// What a window happened to show isn't the list of all of them.
#[test]
fn a_population_seen_in_a_window_makes_its_source_partial() {
    let observed = || {
        populations(RuntimePopulationMembership::ObservedWindow {
            from: culprit_model::UtcInstant::parse(ScanFixture::WINDOW_START).unwrap(),
            until: culprit_model::UtcInstant::parse(ScanFixture::TAKEN_AT).unwrap(),
        })
    };
    let after = |catalog: &RuntimePopulationCatalog, sources: &[(&str, SourceState)]| {
        let mut sources: Vec<_> = sources
            .iter()
            .map(|(name, state)| SourceOutcome { source: SourceId::parse(name).unwrap(), state: *state, reason: None })
            .collect();
        qualify_runtime_populations(Some(catalog), &mut sources);
        sources
            .into_iter()
            .map(|outcome| (outcome.source.as_str().to_owned(), outcome.state, outcome.reason.is_some()))
            .collect::<Vec<_>>()
    };
    use SourceState::{Collected, Empty, Partial, Unavailable};
    let row = |name: &str, state, said| (name.to_owned(), state, said);
    let both = [("other", Collected), ("runtime", Collected)];
    assert_eq!(after(&observed(), &both), [row("other", Collected, false), row("runtime", Partial, true)]);
    assert_eq!(after(&observed(), &[("runtime", Empty)]), [row("runtime", Partial, true)]);
    assert_eq!(after(&observed(), &[("runtime", Unavailable)]), [row("runtime", Unavailable, false)]);
    assert_eq!(after(&observed(), &[]), [row("runtime", Partial, true)], "nobody had recorded the read");

    let whole = populations(RuntimePopulationMembership::NativeCatalog);
    assert_eq!(after(&whole, &both), [row("other", Collected, false), row("runtime", Collected, false)]);
    let invalid = RuntimePopulationCatalog { populations: Vec::new(), ..observed() };
    assert!(after(&invalid, &[]).is_empty());
}

/// A disabled index costs writes nothing. Whether an invalid one does isn't known.
#[test]
fn an_index_is_maintained_unless_it_is_disabled() {
    static DISABLES: Profile = Profile {
        catalog: &culprit_model::profile::CatalogProfile {
            inactive_index_state: |_| IndexState::Disabled,
            ..*profile::PROFILE.catalog
        },
        ..profile::PROFILE
    };
    static INVALIDATES: Profile = Profile {
        catalog: &culprit_model::profile::CatalogProfile {
            inactive_index_state: |_| IndexState::Invalid,
            ..*profile::PROFILE.catalog
        },
        ..profile::PROFILE
    };
    let read = |profile: &'static Profile, is_disabled, state, maintained| {
        let scan = ScanFixture::of(profile).table("orders", |_| {}).index("orders", "by_day", &["day"], |index| {
            (index.is_disabled, index.state, index.maintained) = (is_disabled, state, maintained);
        });
        let mut fields = scan.admit().base().fields().clone();
        let index = fields.indexes.iter_mut().find(|index| index.name == "by_day").unwrap();
        prepare_index_state(index.is_disabled, &mut index.state, &mut index.maintained, profile, &fields.server);
        (index.state.unwrap(), index.maintained)
    };
    let prepared = |profile, is_disabled, maintained| read(profile, is_disabled, None, maintained);
    assert_eq!(prepared(&DISABLES, false, None), (IndexState::Active, Some(true)));
    assert_eq!(prepared(&DISABLES, true, None), (IndexState::Disabled, Some(false)));
    assert_eq!(prepared(&INVALIDATES, true, None), (IndexState::Invalid, None));
    assert_eq!(prepared(&DISABLES, false, Some(false)), (IndexState::Active, Some(false)), "the engine said so");
    for (state, disabled) in [(IndexState::Building, false), (IndexState::MaybeBuilding, true)] {
        assert_eq!(read(&INVALIDATES, disabled, Some(state), None), (state, None), "only the read knows it");
    }
    assert_eq!(read(&INVALIDATES, true, Some(IndexState::Active), None), (IndexState::Invalid, None));
}

/// Lock time the source counted wrong is withdrawn from the statement, and from the list a slow log gives.
#[test]
fn lock_time_that_cannot_be_right_is_withdrawn() {
    let after = |kind, longest_ms: f64| {
        let scan = ScanFixture::healthy()
            .query("q", "UPDATE app.orders SET total = 1", |query| {
                query.max_time_ms = Some(longest_ms);
                query.waits = vec![WaitStat {
                    mechanism: None,
                    category: Some(WaitClass::Lock),
                    wait_type: None,
                    wait_ms: Some(500.0),
                    tasks: None,
                }];
            })
            .query("quiet", "SELECT 1", |_| {})
            .workload(|workload| workload.kind = Some(kind));
        let mut fields = scan.admit().base().fields().clone();
        let mut waits = vec!["Lock", "IO"];
        let mut notes = Vec::new();
        let timing = InflatedLockTime::new(
            |timing| timing.recorded_lock_ms > timing.longest_or_mean_ms,
            |statements| message!("health.label.whole_server", label = statements.to_string()),
        );
        invalidate_inflated_lock_waits(fields.workload.as_mut(), &mut waits, &mut notes, &timing, |wait| *wait);
        let query = &fields.workload.unwrap().queries[0];
        let said: Vec<_> = notes.iter().map(|note| note.message.to_string()).collect();
        (query.observed_wait_ms(WaitClass::Lock).is_some(), waits, said)
    };
    use WorkloadKind::{SlowLog, StatementStats};
    let one = vec!["1 (whole server)".to_owned()];
    assert_eq!(after(SlowLog, 499.0), (false, vec!["IO"], one.clone()));
    assert_eq!(after(StatementStats, 499.0), (false, vec!["Lock", "IO"], one));
    assert_eq!(after(SlowLog, 500.0), (true, vec!["Lock", "IO"], Vec::new()));
}

fn check(id: &str, requires: &[Capability]) -> CheckInfo {
    CheckInfo {
        id: check_id(id),
        title: id.into(),
        category: Category::Queries,
        engines: vec![profile::ID],
        requires: requires.to_vec(),
        description: String::new(),
    }
}

fn check_id(id: &str) -> CheckId {
    CheckId::parse(id).unwrap()
}

fn finding(check: &str, key: &str) -> Finding {
    use crate::refine::test_support;
    let subject = Subject { kind: SubjectKind::Table, name: format!("app.{key}") };
    let mut finding = test_support::finding(check, key, Category::Queries, subject);
    (finding.severity, finding.actionability, finding.inactive) = (Severity::Low, Actionability::NeedsAttention, false);
    finding
}

#[test]
fn a_finding_belongs_to_the_check_that_made_it() {
    let owners = |checks: &[&str]| {
        let findings: Vec<_> = checks.iter().map(|check| finding(check, "orders")).collect();
        verify_finding_owners(&check_id("one"), &findings).is_ok()
    };
    assert!(owners(&[]));
    assert!(owners(&["one", "one"]));
    assert!(!owners(&["one", "two"]));
}

/// A check whose capability is missing is locked with the reason the scan gave for that capability.
#[test]
fn a_locked_check_says_what_is_missing() {
    let scan = ScanFixture::healthy().with(|fields| {
        fields.server.missing = [(Capability::WaitStats, "No right."), (Capability::Sessions, "Turned off.")]
            .into_iter()
            .map(|(capability, reason)| {
                MissingCapability::new(capability, message!("health.label.whole_server", label = reason))
            })
            .collect();
    });
    let scan = scan.admit();
    let evidence = |id: &str| match id {
        "partly" => CheckEvidence::Queries {
            assessed: vec!["q1".into()],
            reason: Some(LocalizedText::engine("One had no plan.")),
        },
        "fully" => CheckEvidence::Queries { assessed: vec!["q1".into()], reason: None },
        "unread" => CheckEvidence::Unavailable(LocalizedText::engine("It failed.")),
        "foreign" => CheckEvidence::NotApplicable(LocalizedText::engine("No such thing here.")),
        "thin" => CheckEvidence::Insufficient(LocalizedText::engine("Too short.")),
        "server" | "busy" => CheckEvidence::OfWholeServer(LocalizedText::engine("The whole server, 2 h.")),
        _ => CheckEvidence::Available,
    };
    let checks = [
        check("sessions", &[Capability::StatementStats, Capability::Sessions]),
        check("history", &[Capability::PlanCache]),
        check("partly", &[]),
        check("fully", &[]),
        check("unread", &[]),
        check("foreign", &[]),
        check("thin", &[]),
        check("server", &[]),
        check("busy", &[]),
    ];
    let detection = detect(
        &checks,
        &scan.base().fields().server,
        scan.roster(),
        |check| Ok(check.clone()),
        |check| evidence(check.id.as_str()),
        |check| Ok(vec![finding(check.id.as_str(), "orders")].into()),
    )
    .unwrap();
    let mut assessments = detection.assessments;
    let of = |assessments: &[CheckAssessment], id: &str| {
        let found = assessments.iter().find(|assessment| assessment.check.as_str() == id).unwrap();
        (found.status, found.reason.as_ref().map(ToString::to_string).unwrap_or_default(), found.assessed_queries.len())
    };
    let sessions = of(&assessments, "sessions");
    assert_eq!((sessions.0, sessions.1.as_str()), (CheckStatus::Unavailable, "Turned off. (whole server)"));
    assert!(of(&assessments, "history").1.contains("PlanCache"), "nobody gave a reason");
    assert_eq!(of(&assessments, "partly"), (CheckStatus::InsufficientEvidence, "One had no plan.".into(), 1));
    assert_eq!(of(&assessments, "fully"), (CheckStatus::Assessed, String::new(), 1));
    assert_eq!(of(&assessments, "unread").0, CheckStatus::Unavailable);
    assert_eq!(of(&assessments, "foreign").0, CheckStatus::NotApplicable);
    assert_eq!(of(&assessments, "thin").0, CheckStatus::InsufficientEvidence);
    let of_the_server = (CheckStatus::Assessed, "The whole server, 2 h.".to_string(), 0);
    assert_eq!(of(&assessments, "server"), of_the_server);
    let ran: Vec<_> = detection.findings.iter().map(|finding| finding.check.as_str()).collect();
    assert_eq!(ran, ["partly", "fully", "thin", "server", "busy"], "partial evidence can still show a problem");
    let locked: Vec<_> =
        detection.locked.iter().map(|locked| (locked.check.id.as_str(), &locked.missing[..])).collect();
    assert_eq!(locked, [("sessions", &[Capability::Sessions][..]), ("history", &[Capability::PlanCache])]);

    // The report lists the first check's finding, and had no room for the second one's.
    assessments.iter_mut().find(|assessment| assessment.check.as_str() == "thin").unwrap().unlisted =
        vec![finding("thin", "orders").id];
    let listed: Vec<_> =
        detection.findings.into_iter().filter(|finding| ["partly", "busy"].contains(&finding.check.as_str())).collect();
    finalize_check_assessments(&mut assessments, &listed, |finding| finding);
    assert_eq!(of(&assessments, "server"), of_the_server);
    // Beside a finding, a reason says that something wasn't read.
    assert_eq!(of(&assessments, "busy"), (CheckStatus::Findings, String::new(), 0));
    assert_eq!(of(&assessments, "partly"), (CheckStatus::Findings, "One had no plan.".into(), 1));
    assert_eq!(of(&assessments, "thin").0, CheckStatus::Findings);
    assert_eq!(of(&assessments, "fully").0, CheckStatus::Assessed);
}

/// A finding about the past is history whatever it asked for. An optional improvement stays one only while it is small.
#[test]
fn findings_are_settled_and_ranked() {
    let settled = |change: fn(&mut Finding)| {
        let mut found = vec![finding("one", "orders")];
        change(&mut found[0]);
        finalize_and_rank_findings(&mut found, |finding| finding, |finding| finding, |_| false);
        found.remove(0).actionability
    };
    use Actionability::{History, NeedsAttention, OptionalImprovement};
    assert_eq!(settled(|_| ()), NeedsAttention);
    assert_eq!(settled(|finding| finding.inactive = true), History);
    assert_eq!(settled(|finding| finding.actionability = OptionalImprovement), OptionalImprovement);
    let grown = settled(|finding| {
        (finding.actionability, finding.severity) = (OptionalImprovement, Severity::Medium);
    });
    assert_eq!(grown, NeedsAttention);

    let mut found =
        vec![finding("one", "past"), finding("one", "low"), finding("one", "high"), finding("one", "costly")];
    found[0].inactive = true;
    (found[0].severity, found[2].severity) = (Severity::High, Severity::High);
    (found[1].impact.score, found[3].impact.score) = (1.0, 2.0);
    finalize_and_rank_findings(&mut found, |finding| finding, |finding| finding, |_| false);
    let order: Vec<_> = found.iter().map(|finding| finding.subject.name.as_str()).collect();
    assert_eq!(order, ["app.high", "app.costly", "app.low", "app.past"]);
}

/// A last run that is only the first scan says nothing about when the statement stopped. That matters for history alone.
#[test]
fn only_a_finding_about_the_past_can_end_at_the_first_scan() {
    let first = culprit_model::UtcInstant::parse(ScanFixture::WINDOW_START).unwrap();
    let later = culprit_model::UtcInstant::parse(ScanFixture::TAKEN_AT).unwrap();
    for (inactive, last_seen, expected) in
        [(true, Some(&first), true), (true, Some(&later), false), (true, None, false), (false, Some(&first), false)]
    {
        let mut found = vec![finding("one", "orders")];
        (found[0].inactive, found[0].last_seen) = (inactive, last_seen.cloned());
        finalize_and_rank_findings(&mut found, |finding| finding, |finding| finding, |last| last == first.as_str());
        assert_eq!(found[0].facts.last_seen_by_first_scan, expected, "{inactive} {last_seen:?}");
    }
}
