use std::sync::Mutex;

use culprit_model::{
    Coverage, DatabaseIdentity, EngineId, EngineRefusal, JobEntryRow, LocalizedText, Metric, NativeIdentity,
    SectionBody, SectionCell, SectionColumn, SectionEntry, SectionProvenance, SectionStatus, SectionTable,
    SectionValue, SharedResourceIdentity, SharedResourceKind, Source, SourceId, SourceState, Unit, UtcInstant,
    catalog_key,
    finding::{Actionability, Category, DashboardSignalSlot, ElapsedTimeExplanation, FindingRole, SubjectKind},
};

use crate::{
    Check, CheckDecl, ConfigCase, Contributed, Contributions, Judges, Scan,
    engine_policy::AnalysisPolicies,
    evidence::{self, RateBasis, requirements::Requirement},
    sections::{SectionDecl, generic, jobs},
    settings::counter_rate_per_day,
    test_support::{ScanFixture, profile},
};

const SOURCE: Source = Source {
    name: "fixture statistics",
    reads: catalog_key!("engine.query_log.source.reads"),
    delivers: &[],
    needs: &[],
};
const SIDE_SOURCE: Source = Source { name: "fixture supplement", ..SOURCE };

/// Every section of these tests describes the same scan.
fn provenance() -> SectionProvenance {
    ScanFixture::healthy().admit().origin()
}

#[test]
fn scan_refuses_a_handle_for_another_engine() {
    let foreign =
        ScanFixture::healthy().with(|fields| fields.server.engine = EngineId::from_static("other-owner")).admit();
    let contributions = Contributions::default();
    let result = Scan::open(foreign.base(), profile::engine(), &contributions, &AnalysisPolicies::default());
    assert_eq!(result.err().unwrap().code, culprit_model::Error::from(EngineRefusal::InvalidSource).code);
}

#[test]
fn slots_require_the_selected_acquisition_and_preserve_missing_evidence() {
    let fixture = ScanFixture::healthy().admit();
    let base = fixture.base();
    let engine = profile::engine();
    let empty = Contributions::default();
    let scan = Scan::open(base, engine, &empty, &AnalysisPolicies::default()).unwrap();
    assert!(scan.config_cases().is_none());
    assert!(scan.dashboard_signals().is_none());
    assert!(scan.jobs().is_none());
    assert!(scan.sections().is_empty());

    let mut origin = provenance();
    origin.taken_at = UtcInstant::parse("2026-10-11T13:00:00+01:00").unwrap();
    let slot = Some(Contributed::new(origin.clone(), vec![ConfigCase::WorkloadCaptureOff]));
    let slots = Contributions { config_cases: slot, ..Default::default() };
    let scan = Scan::open(base, engine, &slots, &AnalysisPolicies::default()).unwrap();
    assert_eq!(scan.config_cases(), Some([ConfigCase::WorkloadCaptureOff].as_slice()));

    let malformed = Contributions {
        config_cases: Some(Contributed::new(
            origin.clone(),
            vec![ConfigCase::WorkloadCaptureNearlyFull { used_mib: f64::NAN, maximum_mib: 1.0 }],
        )),
        ..Default::default()
    };
    assert!(Scan::open(base, engine, &malformed, &AnalysisPolicies::default()).is_err());

    for wrong in [
        SectionProvenance { scan_id: Some("another".into()), ..origin.clone() },
        SectionProvenance {
            database: Some(DatabaseIdentity::server(profile::ID, "another", "fixture.invalid", 1000, None)),
            ..origin.clone()
        },
        SectionProvenance { taken_at: UtcInstant::parse("2026-10-11T12:01:00Z").unwrap(), ..origin.clone() },
        SectionProvenance { engine: EngineId::from_static("other-owner"), ..origin },
    ] {
        let slots = Contributions { config_cases: Some(Contributed::new(wrong, Vec::new())), ..Default::default() };
        assert!(Scan::open(base, engine, &slots, &AnalysisPolicies::default()).is_err());
    }
}

#[test]
fn a_scan_that_names_its_database_refuses_evidence_that_names_none() {
    let database = DatabaseIdentity::server(profile::ID, "orders", "fixture.invalid", 1000, None);
    let fixture = ScanFixture::healthy().with(|fields| fields.identity = Some(database)).admit();
    let scan = fixture.scan();
    assert!(scan.require_origin(&fixture.origin()).is_ok());
    let unnamed = SectionProvenance { database: None, ..fixture.origin() };
    assert_eq!(
        scan.require_origin(&unnamed).unwrap_err().code,
        culprit_model::Error::from(EngineRefusal::InvalidSource).code
    );
}

#[test]
fn automatic_correction_requires_matching_provenance_and_keeps_off_distinct_from_unknown() {
    let fixture = ScanFixture::healthy().admit();
    let base = fixture.base();
    let owner = profile::engine();
    let empty = Contributions::default();
    let scan = Scan::open(base, owner, &empty, &AnalysisPolicies::default()).unwrap();
    assert_eq!(scan.automatic_plan_correction(), None);
    assert!(!*scan.contribution(&Contributed::new(provenance(), false)).unwrap());
    let stale = SectionProvenance { scan_id: Some("previous".into()), ..provenance() };
    assert!(scan.contribution(&Contributed::new(stale.clone(), false)).is_err());

    for enabled in [false, true] {
        let contributions = Contributions {
            automatic_plan_correction: Some(Contributed::new(provenance(), enabled)),
            ..Default::default()
        };
        assert_eq!(
            Scan::open(base, owner, &contributions, &AnalysisPolicies::default()).unwrap().automatic_plan_correction(),
            Some(enabled)
        );
    }
    let contributions =
        Contributions { automatic_plan_correction: Some(Contributed::new(stale, false)), ..Default::default() };
    assert!(Scan::check_origins(base, &contributions).is_err());
    assert!(Scan::open(base, owner, &contributions, &AnalysisPolicies::default()).is_err());
}

#[test]
fn optional_rates_refuse_unknown_and_keep_measured_zero() {
    assert_eq!(counter_rate_per_day(None, 0.0), None);
    assert_eq!(counter_rate_per_day(Some(0.5), 0.0), None);
    assert_eq!(counter_rate_per_day(Some(1.0), 0.0), Some(0.0));
    assert_eq!(counter_rate_per_day(Some(12.0), 10.0), Some(20.0));
    assert!(!RateBasis::CounterHours(19.0).per_day_is_measured());
    assert!(RateBasis::CounterHours(20.0).per_day_is_measured());
    assert!(!evidence::silent_long_enough(71_999.0));
    assert!(evidence::silent_long_enough(72_000.0));
}

mod external_consumer {
    use culprit_check_kit::{
        CheckDecl, Decision, Diagnosis, Evidence, ImpactEvidence, MetricEvidence, MetricValue, Scan, ScoreBasis, Tense,
        Verdict, Wording, Words, WorstCases, check, evidence::RateBasis,
    };
    use culprit_model::{
        CheckId, MetricKey, Result, Severity, Unit,
        finding::{Actionability, Category, Confidence, FindingFacts, QueryRef, Subject, SubjectKind},
    };
    use std::sync::Mutex;

    pub(super) struct Detector {
        pub declaration: CheckDecl,
        /// How many databases it finds, each with a number behind its name after the first.
        pub cases: usize,
        pub visits: Mutex<Vec<&'static str>>,
    }

    impl Diagnosis for Detector {
        type Case<'s> = &'s str;

        fn declaration(&self) -> &CheckDecl {
            &self.declaration
        }

        fn finding_family<'a>(&'a self, _: &&str) -> &'a CheckId {
            static ALTERNATE_FAMILY: std::sync::LazyLock<CheckId> =
                std::sync::LazyLock::new(|| CheckId::parse("alternate-example").unwrap());
            &ALTERNATE_FAMILY
        }

        fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<&'s str>>> {
            self.visits.lock().unwrap().push("decide");
            let database = &scan.server().database;
            let case = |at: usize| {
                Ok(Decision {
                    case: database.as_str(),
                    subject_key: if at == 0 { database.clone() } else { format!("{database}{at}") },
                    subject: Subject { kind: SubjectKind::Database, name: database.clone() },
                    evidence: Evidence {
                        impact: ImpactEvidence { score: ScoreBasis::DatabaseTimeShare(0.04), ..Default::default() },
                        metrics: vec![
                            MetricEvidence {
                                key: Some(MetricKey::parse("common.metric.runs")?),
                                value: MetricValue::Number { value: 0.0, unit: Unit::Count },
                            },
                            MetricEvidence { key: None, value: MetricValue::Number { value: 1.0, unit: Unit::Count } },
                        ],
                        queries: vec![QueryRef { id: "statement".into(), plan_node: None, note: None }],
                        ..Default::default()
                    },
                    facts: FindingFacts::default(),
                    rate_basis: RateBasis::CounterHours(24.0),
                    tense: Tense::Historical,
                })
            };
            (0..self.cases).map(case).collect()
        }

        fn list(&self, _: &&str) -> Option<WorstCases> {
            Some(WorstCases::first(2))
        }

        fn verdict(&self, case: &&str) -> Verdict {
            self.visits.lock().unwrap().push("verdict");
            assert_eq!(*case, "orders");
            Verdict {
                severity: Severity::Medium,
                confidence: Confidence::High,
                actionability: Actionability::History,
                category: Category::Queries,
            }
        }

        fn word(&self, wording: &Wording<'_>, case: &&str) -> Words {
            self.visits.lock().unwrap().push("word");
            assert!(wording.rate_basis().per_day_is_measured());
            assert_eq!(wording.tense(), Tense::Historical);
            Words {
                subject_name: Some(wording.qualified_name(&[case])),
                title: wording.qualified_name(&[case]),
                summary: culprit_model::t!("core.finding.actionability.history"),
                metric_labels: vec![culprit_model::t!("common.metric.runs"); 2],
                metric_texts: vec![None, Some("recorded".into())],
                query_notes: vec![Some("one observed statement".into())],
                ..Default::default()
            }
        }
    }

    check!(Detector);
}

crate::check_list! {
    /// The list of an application that embeds Culprit.
    enum ExternalCheck {
        Example = "external-example",
    }
}

/// A list has room for the worst cases only. The others keep their IDs, so nobody takes them for fixed, and each listed
/// finding says how many there are, so nobody takes the list for all of them.
#[test]
fn a_cut_list_keeps_the_ids_of_the_others_and_says_how_many_there_are() {
    let fixture = ScanFixture::healthy().admit();
    let slots = Contributions::default();
    let scan = Scan::open(fixture.base(), profile::engine(), &slots, &AnalysisPolicies::default()).unwrap();
    let run = |cases| {
        let declaration =
            CheckDecl::new(ExternalCheck::Example, Category::Queries, crate::who::MEASURED_STATEMENT, &[], || {
                crate::CheckText {
                    title: "External example".into(),
                    description: "External diagnosis used by the embedding application.".into(),
                }
            });
        let found =
            external_consumer::Detector { declaration, cases, visits: Mutex::new(Vec::new()) }.run(&scan).unwrap();
        let said: Vec<_> = found.listed.iter().map(|finding| finding.caveats.clone()).collect();
        let recipes = found.listed.iter().map(|finding| finding.facts.messages.other.len()).collect::<Vec<_>>();
        let listed: Vec<_> = found.listed.into_iter().map(|finding| finding.id.to_string()).collect();
        (listed, found.unlisted.into_iter().map(|id| id.to_string()).collect::<Vec<_>>(), said, recipes)
    };
    let ids = |names: &[&str]| names.iter().map(|name| format!("alternate-example:{name}")).collect::<Vec<_>>();
    let (listed, unlisted, said, recipes) = run(2);
    assert_eq!((listed, unlisted), (ids(&["orders", "orders1"]), ids(&[])));
    assert_eq!(said, [Vec::<String>::new(), Vec::new()], "the list had room for all of them");
    let (listed, unlisted, said, of_a_cut_list) = run(4);
    assert_eq!((listed, unlisted), (ids(&["orders", "orders1"]), ids(&["orders2", "orders3"])));
    let sentence = "This is one of the 2 worst of 4 that this check found. The others aren't listed.";
    assert_eq!(said, [[sentence], [sentence]]);
    let with_the_sentence: Vec<_> = recipes.iter().map(|others| others + 1).collect();
    assert_eq!(of_a_cut_list, with_the_sentence, "without its recipe the sentence gets lost when a report is shared");
}

#[test]
fn only_a_check_that_says_so_judges_a_whole_server_and_its_finding_names_it() {
    let fixture = ScanFixture::healthy().admit();
    let server = |kind| SharedResourceIdentity {
        engine: profile::engine().id(),
        kind,
        namespace: NativeIdentity::new("fixture-network"),
        native: NativeIdentity::new("db-host-1"),
    };
    let run = |judges, whole_server| {
        let responsible = crate::who::MEASURED_STATEMENT;
        let mut declaration =
            CheckDecl::new(ExternalCheck::Example, Category::Queries, responsible, &[], || crate::CheckText {
                title: "External example".into(),
                description: "External diagnosis used by the embedding application.".into(),
            });
        declaration.judges = judges;
        let about = Contributions { whole_server, ..Default::default() };
        let scan = Scan::open(fixture.base(), profile::engine(), &about, &AnalysisPolicies::default()).unwrap();
        let assesses = declaration.can_assess_absence(&scan);
        let visits = Mutex::new(Vec::new());
        let mut found = external_consumer::Detector { declaration, cases: 1, visits }.run(&scan).unwrap().listed;
        assert!(found.len() <= 1);
        found.pop().map(|finding| (finding.subject.kind, finding.summary)).ok_or(assesses)
    };

    let (kind, about_one) = run(Judges::OneDatabase, None).unwrap();
    assert_eq!(kind, SubjectKind::Database);
    assert_eq!(run(Judges::WholeServerToo, None).unwrap(), (kind, about_one.clone()));

    // A check that says nothing about servers finds nothing there, and doesn't claim that all is well either.
    assert_eq!(
        CheckDecl::new(
            ExternalCheck::Example,
            Category::Queries,
            crate::who::MEASURED_STATEMENT,
            &[],
            || unreachable!()
        )
        .judges,
        Judges::OneDatabase
    );
    assert_eq!(run(Judges::OneDatabase, Some(server(SharedResourceKind::Instance))), Err(false));

    for (native, place) in [
        (SharedResourceKind::Instance, "on the server"),
        (SharedResourceKind::Pool, "in the pool"),
        (SharedResourceKind::Cluster, "in the cluster"),
        (SharedResourceKind::Node, "on the node"),
    ] {
        let (kind, summary) = run(Judges::WholeServerToo, Some(server(native))).unwrap();
        assert_eq!(kind, SubjectKind::Server);
        assert_eq!(summary, format!("{about_one} This concerns every database {place} db-host-1."));
    }
    // What a server recorded about one of its databases doesn't concern the others.
    let recorded = run(Judges::RecordsOfAServerToo, Some(server(SharedResourceKind::Instance))).unwrap();
    assert_eq!(recorded, (SubjectKind::Server, about_one));
}

#[test]
fn external_check_preserves_decision_verdict_and_wording_order() {
    let fixture = ScanFixture::healthy().admit();
    let base = fixture.base();
    let slots = Contributions::default();
    let scan = Scan::open(base, profile::engine(), &slots, &AnalysisPolicies::default()).unwrap();
    let mut declaration = CheckDecl::new(
        ExternalCheck::Example,
        Category::Queries,
        crate::who::MEASURED_STATEMENT,
        &[Requirement::Source(SOURCE.name)],
        || crate::CheckText {
            title: "External example".into(),
            description: "External diagnosis used by the embedding application.".into(),
        },
    );
    declaration.refine_role = Some(FindingRole::HeavyQuery);
    declaration.dashboard_slot = Some(DashboardSignalSlot::OperationalHealth);
    declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
    assert!(!declaration.can_assess_absence(&scan));
    let detector = external_consumer::Detector { declaration, cases: 1, visits: Mutex::new(Vec::new()) };
    let check: &dyn Check = &detector;
    let findings = check.run(&scan).unwrap().listed;
    // The second wording keeps the recipe of every text.
    assert_eq!(*detector.visits.lock().unwrap(), ["decide", "verdict", "word", "word"]);
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert_eq!(finding.id.as_str(), "alternate-example:orders");
    assert_eq!(finding.check.as_str(), "external-example");
    assert_eq!(finding.subject.name, r#""orders""#);
    assert_eq!(finding.title, r#""orders""#);
    assert_eq!(finding.impact.score, 20.0);
    assert_eq!(finding.actionability, Actionability::History);
    assert_eq!(finding.metrics[0].value, 0.0);
    assert_eq!(finding.metrics[0].text, None);
    assert_eq!(finding.metrics[1].text.as_deref(), Some("recorded"));
    assert_eq!(finding.queries[0].note.as_deref(), Some("one observed statement"));
    assert_eq!(finding.facts.refine_role, Some(FindingRole::HeavyQuery));
    assert_eq!(finding.facts.signal_slot, Some(DashboardSignalSlot::OperationalHealth));
    assert_eq!(finding.facts.explains_elapsed_time, Some(ElapsedTimeExplanation::Direct));
}

#[test]
fn job_source_outcomes_retain_the_reason_for_each_coverage_gap() {
    use crate::sections::job_source_outcome;
    use culprit_model::{ErrorCode, StateSourceCoverage, error_detail::CollectionStop, message};

    let stopped = CollectionStop::TimedOut;
    for (coverage, expected) in [
        (StateSourceCoverage::collected(SOURCE.name.into(), 2), message!("view.jobs.limit.read")),
        (StateSourceCoverage::observed(SOURCE.name.into(), 1, false), message!("view.jobs.source.partial")),
        (
            StateSourceCoverage::unavailable(SOURCE.name.into(), ErrorCode::PermissionDenied, None),
            message!("view.jobs.source.unavailable"),
        ),
        (
            StateSourceCoverage::unavailable(SOURCE.name.into(), ErrorCode::Timeout, Some(stopped)),
            message!("model.limits.timeout"),
        ),
    ] {
        let outcome = job_source_outcome(&coverage, 1, true).unwrap();
        let reason = outcome.reason.unwrap();
        assert_eq!(reason.source(), Some(&expected));
        assert_eq!(reason.text(), expected.render());
    }
    let complete = StateSourceCoverage::collected(SOURCE.name.into(), 1);
    assert!(job_source_outcome(&complete, 1, true).unwrap().reason.is_none());
}

#[test]
fn generic_sections_preserve_coverage_states_and_allowlisted_columns() {
    let source = SourceId::parse(SOURCE.name).unwrap();
    let sources = [source];
    let decl = SectionDecl { id: "sample", sources: &sources, public_fields: &["runs"] };
    for (state, status, rows) in [
        (None, SectionStatus::Unknown, None),
        (Some(SourceState::Empty), SectionStatus::Empty, Some(0)),
        (Some(SourceState::Unavailable), SectionStatus::Unavailable, None),
        (Some(SourceState::NotApplicable), SectionStatus::NotApplicable, None),
        (Some(SourceState::Partial), SectionStatus::Partial, None),
        (Some(SourceState::Collected), SectionStatus::Collected, None),
    ] {
        let mut coverage = Coverage::default();
        if let Some(state) = state {
            coverage.recorded(&SOURCE, state, Some("fixture reason".into()));
        }
        let input = decl.header(LocalizedText::engine("sample"), provenance(), &coverage, None, Vec::new());
        let keys = ["runs", "private"];
        let cell = SectionCell::Number { value: 0.0, unit: Unit::Count };
        let section = generic(
            input,
            SectionBody {
                values: keys
                    .into_iter()
                    .map(|key| SectionValue { key: key.into(), label: LocalizedText::engine(key), cell: cell.clone() })
                    .collect(),
                tables: vec![SectionTable {
                    columns: keys
                        .into_iter()
                        .map(|key| SectionColumn { key: key.into(), label: LocalizedText::engine(key) })
                        .collect(),
                    rows: vec![keys.into_iter().map(|key| (key.into(), cell.clone())).collect()],
                }],
                ..Default::default()
            },
        );
        assert_eq!(section.header.status, status);
        assert_eq!(section.header.observed_rows, rows);
        assert_eq!(
            section.header.unavailable_reasons.len(),
            matches!(status, SectionStatus::Unavailable | SectionStatus::NotApplicable) as usize
        );
        assert_eq!(section.header.limitations.len(), (status == SectionStatus::Partial) as usize);
        if matches!(status, SectionStatus::Collected | SectionStatus::Partial | SectionStatus::Empty) {
            assert_eq!(section.body.values.len(), 1);
            assert_eq!(section.body.tables[0].rows[0].len(), 1);
            assert_eq!(section.body.tables[0].rows[0].get("runs"), Some(&cell));
        } else {
            assert!(section.body.values.is_empty());
            assert!(section.body.tables.is_empty());
        }
    }
}

#[test]
fn jobs_publish_only_observed_sources_and_permitted_metrics() {
    let sources = [SourceId::parse(SOURCE.name).unwrap(), SourceId::parse(SIDE_SOURCE.name).unwrap()];
    let declaration = SectionDecl { id: "jobs", sources: &sources, public_fields: &["runs"] };
    let mut coverage = Coverage::default();
    coverage.recorded(&SOURCE, SourceState::Collected, None);
    coverage.recorded(&SIDE_SOURCE, SourceState::Unavailable, Some("denied".into()));
    let row = |source: &SourceId| JobEntryRow {
        source: source.clone(),
        job_id: None,
        observation_key: "sample".into(),
        state: None,
        occurred_at: None,
        entry: SectionEntry {
            title: LocalizedText::engine("Job"),
            explanation: LocalizedText::engine("fixture"),
            values: Vec::new(),
            investigation: Vec::new(),
            verification: Vec::new(),
        },
        metrics: vec![
            Metric::new("Runs", 0.0, Unit::Count).keyed("runs"),
            Metric::new("Private", 1.0, Unit::Count).keyed("hidden"),
        ],
    };
    let section = jobs(
        declaration.header(LocalizedText::engine("Jobs"), provenance(), &coverage, Some(1), Vec::new()),
        sources.iter().map(row).collect(),
    );
    assert_eq!(section.header.status, SectionStatus::Partial);
    assert_eq!(section.header.observed_rows, Some(1));
    assert_eq!(section.header.unavailable_reasons[0].source, sources[1]);
    assert!(section.header.limitations.is_empty());
    assert_eq!(section.rows.len(), 1);
    assert_eq!(section.rows[0].metrics.len(), 1);
    assert_eq!(section.rows[0].metrics[0].value, 0.0);

    let mut coverage = Coverage::default();
    coverage.recorded(&SOURCE, SourceState::Empty, None);
    let declaration = SectionDecl { id: "jobs", sources: &sources[..1], public_fields: &[] };
    let empty = jobs(
        declaration.header(LocalizedText::engine("Jobs"), provenance(), &coverage, None, Vec::new()),
        vec![row(&sources[0])],
    );
    assert_eq!(empty.header.observed_rows, Some(0));
    assert!(empty.rows.is_empty());
}

#[test]
fn a_healthy_fixture_was_read_in_full_until_a_test_says_otherwise() {
    use culprit_model::{check_evidence::CheckEvidence, coverage::sources, engine_access::EngineAccess};

    let assess = |fixture: ScanFixture, requirement| {
        let fixture = fixture.admit();
        evidence::requirements::assess_in(
            &[requirement],
            fixture.scan().base(),
            EngineAccess::admitted(profile::engine()),
        )
    };
    let empty = ScanFixture::healthy();
    let filled = empty.clone().table("invoices", |_| {}).query("q", "SELECT 1", |_| {});
    for fixture in [empty, filled.clone()] {
        assert!(matches!(assess(fixture, Requirement::IndexCatalog), CheckEvidence::Available));
    }
    let work = Requirement::Query(evidence::requirements::QueryMeasure::Work);
    assert!(matches!(assess(filled.clone(), work), CheckEvidence::Available));
    let failed = filled.clone().source(sources::TABLES, SourceState::Unavailable);
    assert!(matches!(assess(failed, Requirement::IndexCatalog), CheckEvidence::Unavailable(_)));
    let partial = filled.source(sources::WORKLOAD, SourceState::Partial);
    assert!(matches!(assess(partial, work), CheckEvidence::Insufficient(_)));
}
