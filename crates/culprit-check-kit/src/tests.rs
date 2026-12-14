use std::sync::Mutex;

use culprit_model::{
    CheckId, Coverage, DatabaseIdentity, EngineId, EngineRefusal, Environment, JobEntryRow, LocalizedText, Metric,
    SectionBody, SectionCell, SectionColumn, SectionEntry, SectionProvenance, SectionStatus, SectionTable,
    SectionValue, ServerInfo, SnapshotBase, SnapshotBaseFields, Source, SourceId, SourceState, Unit, UtcInstant,
    catalog_key,
    finding::{Actionability, Category, DashboardSignalSlot, ElapsedTimeExplanation, Finding, FindingRole},
};

use crate::{
    Check, CheckDecl, ConfigCase, Contributed, Contributions, Scan,
    evidence::{self, RateBasis, requirements::Requirement},
    sections::{SectionDecl, generic, jobs},
};

pub(crate) mod profile;

const SOURCE: Source =
    Source { name: "fixture statistics", reads: catalog_key!("engine.query_log.source.reads"), delivers: &[] };
const SIDE_SOURCE: Source = Source { name: "fixture supplement", ..SOURCE };
const TIME: &str = "2026-03-01T10:00:00Z";
const SCAN_ID: &str = "00000000-0000-0000-0000-000000000001";

fn base(engine: EngineId, coverage: Coverage) -> SnapshotBase {
    SnapshotBase::assemble(
        SnapshotBaseFields {
            id: SCAN_ID.into(),
            connection: "fixture".into(),
            environment: Environment::Development,
            taken_at: UtcInstant::parse(TIME).unwrap(),
            duration_ms: 10.0,
            server: ServerInfo {
                engine,
                product: "fixture".into(),
                version: "1.0".into(),
                edition: None,
                cloud: None,
                platform: None,
                database: "orders".into(),
                database_size_bytes: None,
                started_at: None,
                read_only_session: true,
                capabilities: Vec::new(),
                missing: Vec::new(),
            },
            identity: None,
            runtime_populations: None,
            workload: None,
            query_families: Vec::new(),
            tables: Vec::new(),
            indexes: Vec::new(),
            columns: Vec::new(),
            foreign_keys: Vec::new(),
            missing_indexes: Vec::new(),
            statistics: Vec::new(),
            constraints: Vec::new(),
            histograms: None,
            settings: Vec::new(),
            waits: Vec::new(),
            resources: Vec::new(),
            pressure: None,
            deadlocks: None,
            evictions_before: None,
            sizes_before: None,
            scan_request: None,
            notes: Vec::new(),
            sources: Vec::new(),
        },
        coverage,
    )
    .unwrap()
}

fn provenance() -> SectionProvenance {
    SectionProvenance {
        engine: profile::ID,
        scan_id: Some(SCAN_ID.into()),
        database: None,
        taken_at: UtcInstant::parse(TIME).unwrap(),
    }
}

#[test]
fn scan_refuses_a_handle_for_another_engine() {
    let foreign = base(EngineId::from_static("other-owner"), Coverage::default());
    let contributions = Contributions::default();
    let result = Scan::open(&foreign, profile::engine(), &contributions);
    assert_eq!(result.err().unwrap().code, culprit_model::Error::from(EngineRefusal::InvalidSource).code);
}

#[test]
fn slots_require_the_selected_acquisition_and_preserve_missing_evidence() {
    let base = base(profile::ID, Coverage::default());
    let engine = profile::engine();
    let empty = Contributions::default();
    let scan = Scan::open(&base, engine, &empty).unwrap();
    assert!(scan.config_cases().is_none());
    assert!(scan.dashboard_signals().is_none());
    assert!(scan.jobs().is_none());
    assert!(scan.sections().is_empty());

    let mut origin = provenance();
    origin.taken_at = UtcInstant::parse("2026-03-01T11:00:00+01:00").unwrap();
    let slot = Some(Contributed::new(origin.clone(), vec![ConfigCase::WorkloadCaptureOff]));
    let slots = Contributions { config_cases: slot, ..Default::default() };
    let scan = Scan::open(&base, engine, &slots).unwrap();
    assert_eq!(scan.config_cases(), Some([ConfigCase::WorkloadCaptureOff].as_slice()));

    let malformed = Contributions {
        config_cases: Some(Contributed::new(
            origin.clone(),
            vec![ConfigCase::WorkloadCaptureNearlyFull { used_mib: f64::NAN, maximum_mib: 1.0 }],
        )),
        ..Default::default()
    };
    assert!(Scan::open(&base, engine, &malformed).is_err());

    for wrong in [
        SectionProvenance { scan_id: Some("another".into()), ..origin.clone() },
        SectionProvenance {
            database: Some(DatabaseIdentity::server(profile::ID, "another", "fixture.invalid", 1000, None)),
            ..origin.clone()
        },
        SectionProvenance { taken_at: UtcInstant::parse("2026-03-01T10:01:00Z").unwrap(), ..origin.clone() },
        SectionProvenance { engine: EngineId::from_static("other-owner"), ..origin },
    ] {
        let slots = Contributions { config_cases: Some(Contributed::new(wrong, Vec::new())), ..Default::default() };
        assert!(Scan::open(&base, engine, &slots).is_err());
    }
}

#[test]
fn automatic_correction_requires_matching_provenance_and_keeps_off_distinct_from_unknown() {
    let base = base(profile::ID, Coverage::default());
    let owner = profile::engine();
    let empty = Contributions::default();
    let scan = Scan::open(&base, owner, &empty).unwrap();
    assert_eq!(scan.automatic_plan_correction(), None);
    assert!(!*scan.contribution(&Contributed::new(provenance(), false)).unwrap());
    let stale = SectionProvenance { scan_id: Some("previous".into()), ..provenance() };
    assert!(scan.contribution(&Contributed::new(stale.clone(), false)).is_err());

    for enabled in [false, true] {
        let contributions = Contributions {
            automatic_plan_correction: Some(Contributed::new(provenance(), enabled)),
            ..Default::default()
        };
        assert_eq!(Scan::open(&base, owner, &contributions).unwrap().automatic_plan_correction(), Some(enabled));
    }
    let contributions =
        Contributions { automatic_plan_correction: Some(Contributed::new(stale, false)), ..Default::default() };
    assert!(Scan::check_origins(&base, &contributions).is_err());
    assert!(Scan::open(&base, owner, &contributions).is_err());
}

#[test]
fn optional_rates_refuse_unknown_and_keep_measured_zero() {
    assert_eq!(evidence::counter_rate_per_day(None, Some(24.0)), None);
    assert_eq!(evidence::counter_rate_per_day(Some(0.0), None), None);
    assert_eq!(evidence::counter_rate_per_day(Some(0.0), Some(0.5)), None);
    assert_eq!(evidence::counter_rate_per_day(Some(0.0), Some(1.0)), Some(0.0));
    assert_eq!(evidence::counter_rate_per_day(Some(10.0), Some(12.0)), Some(20.0));
    assert_eq!(evidence::counter_rate_per_day(Some(f64::NAN), Some(24.0)), None);
    assert!(!RateBasis::CounterHours(19.0).per_day_is_measured());
    assert!(RateBasis::CounterHours(20.0).per_day_is_measured());
    assert!(!evidence::silent_long_enough(71_999.0));
    assert!(evidence::silent_long_enough(72_000.0));
    assert!(!evidence::absence_is_supported(true, Some(167.0)));
    assert!(!evidence::absence_is_supported(false, Some(168.0)));
    assert!(evidence::absence_is_supported(true, Some(168.0)));
    assert!(!evidence::selective_enough_for_index(None));
    assert!(evidence::selective_enough_for_index(Some(0.0)));
    assert!(evidence::selective_enough_for_index(Some(evidence::INDEX_KEEPS_AT_MOST)));
    assert!(!evidence::selective_enough_for_index(Some(0.5)));
}

mod external_consumer {
    use culprit_check_kit::{
        CheckDecl, Decision, Diagnosis, Evidence, ImpactEvidence, MetricEvidence, MetricValue, Scan, ScoreBasis, Tense,
        Verdict, Wording, Words, check, evidence::RateBasis,
    };
    use culprit_model::{
        CheckId, MetricKey, Result, Severity, Unit,
        finding::{Actionability, Category, Confidence, FindingFacts, QueryRef, Subject, SubjectKind},
    };
    use std::sync::Mutex;

    pub(super) struct Detector {
        pub declaration: CheckDecl,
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
            Ok(vec![Decision {
                case: database,
                subject_key: database.clone(),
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
            }])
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
            assert_eq!(wording.first_statement_word(" /* trivia */ SELECT x"), Some("SELECT"));
            assert_eq!(wording.first_statement_word(" /* unterminated SELECT"), None);
            assert_eq!(wording.first_statement_word(r#""quoted" SELECT"#), None);
            Words {
                subject_name: Some(wording.quote_identifier(case)),
                title: wording.quote_identifier(case),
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

#[test]
fn external_check_preserves_decision_verdict_and_wording_order() {
    let base = base(profile::ID, Coverage::default());
    let slots = Contributions::default();
    let scan = Scan::open(&base, profile::engine(), &slots).unwrap();
    let mut declaration = CheckDecl::new(
        CheckId::parse("external-example").unwrap(),
        Category::Queries,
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
    let detector = external_consumer::Detector { declaration, visits: Mutex::new(Vec::new()) };
    let check: &dyn Check = &detector;
    let findings: Vec<Finding> = check.run(&scan).unwrap();
    assert_eq!(*detector.visits.lock().unwrap(), ["decide", "verdict", "word"]);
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
        let input = decl.header(LocalizedText::raw("sample"), provenance(), &coverage, None, Vec::new());
        let keys = ["runs", "private"];
        let cell = SectionCell::Number { value: Some(0.0), unit: Unit::Count };
        let section = generic(
            input,
            SectionBody {
                values: keys
                    .into_iter()
                    .map(|key| SectionValue { key: key.into(), label: LocalizedText::raw(key), cell: cell.clone() })
                    .collect(),
                tables: vec![SectionTable {
                    columns: keys
                        .into_iter()
                        .map(|key| SectionColumn { key: key.into(), label: LocalizedText::raw(key) })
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
            title: LocalizedText::raw("Job"),
            explanation: LocalizedText::raw("fixture"),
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
        declaration.header(LocalizedText::raw("Jobs"), provenance(), &coverage, Some(1), Vec::new()),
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
        declaration.header(LocalizedText::raw("Jobs"), provenance(), &coverage, None, Vec::new()),
        vec![row(&sources[0])],
    );
    assert_eq!(empty.header.observed_rows, Some(0));
    assert!(empty.rows.is_empty());
}
