//! External composition proof. The Workspace test program runs it, and dev/test_seventh_engine_touchpoints.py counts what a new
//! engine has to touch.

use std::collections::BTreeMap;

use culprit_model::{
    EngineId, EngineOwners, EngineRefusal, Error, PlanPolicy, ProductDescriptor, Profile, Result, Roster, Severity,
    catalog_key,
    plan::{
        Claim, CodecRegistration, ContributionInput, ExportFormat, ExportOptions, InsightArea, NativePlanFacts,
        NodeKind, ParsedPlan, PlanCodec, PlanContributions, PlanInsight, PlanKind, PlanNode, PlanReadError,
        PlanReadStep, PlanRegistration, PlanRuleId, PlanView, PlanViewContext, PortablePlan, Probe,
    },
};
use culprit_plans::export::{export_diff_in, export_plan_in};
use culprit_plans::{CompareCatalogs, PlanScope, PlanSource, compare_in, detect_in, insights_in, read_plan_in};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const SEVENTH: EngineId = EngineId::from_static("fixture-seventh");
static OWNER: EngineId = SEVENTH;
const OTHER: EngineId = EngineId::from_static("sqlite");
const TIME: &str = "2026-03-01T10:00:00Z";
const FORMAT: &str = "fixture-plan";
const RAW_PREFIX: &str = "FIXTURE PLAN ";
const OPERATOR: &str = "Fixture access";
const RULE: &str = "fixture-measured-access";
const VIEW_NOTE: &str = "Fixture measurement comes from the registered codec.";

static PRODUCTS: [ProductDescriptor; 1] = [ProductDescriptor {
    id: "fixture-db",
    label: "Fixture DB",
    plan_format: "engine.plans.format.culprit",
    prefix: None,
    wait_history_override: None,
    index_visibility: None,
    allows_set_persist: false,
    sequence_advice: None,
    histogram: None,
    slow_log_table_lock_time_counts_run: false,
    has_userstat_index_counters: false,
}];

fn rosters() -> (Roster, Roster) {
    // The test owns its profile and reuses an existing SQL grammar and policy vocabulary.
    let other = culprit_portable_roster::builtin_subset(&[OTHER]).unwrap();
    let shared = other.require(&OTHER).unwrap().spec();
    let profile = Box::leak(Box::new(Profile {
        id: &OWNER,
        debug_name: "FixtureSeventh",
        products: &PRODUCTS,
        connection: shared.connection,
        plan: shared.plan,
        grammar: shared.grammar,
        catalog: shared.catalog,
        capabilities: shared.capabilities,
        reporting: shared.reporting,
    }));
    (Roster::new([&*profile], &[&OWNER]).unwrap(), other)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = SEVENTH)]
struct FixtureSeventhPlanFacts {
    node: u32,
    examined: u32,
}

impl NativePlanFacts for FixtureSeventhPlanFacts {
    fn owner(&self) -> &'static EngineId {
        &OWNER
    }

    fn is_empty(&self) -> bool {
        false // Even a measured zero is evidence.
    }

    fn validate(&self, plan: &PortablePlan) -> Result<()> {
        if plan.engine == SEVENTH && plan.root.id == self.node {
            Ok(())
        } else {
            Err(EngineRefusal::InvalidSource.into())
        }
    }

    fn rekey_nodes(&mut self, old_to_new: &BTreeMap<u32, u32>) -> Result<()> {
        self.node = *old_to_new.get(&self.node).ok_or(EngineRefusal::InvalidSource)?;
        Ok(())
    }

    fn redact(&mut self, _: &PortablePlan, _: &PlanPolicy) -> Result<()> {
        Ok(()) // The companion contains only an operator reference and a count.
    }
}

struct FixtureCodec;

fn measured_rows(text: &str) -> Result<u32> {
    text.strip_prefix(RAW_PREFIX)
        .and_then(|rows| rows.parse().ok())
        .ok_or_else(|| Error::from(EngineRefusal::InvalidSource))
}

impl PlanCodec for FixtureCodec {
    type Facts = FixtureSeventhPlanFacts;

    fn parse(&self, probe: &Probe<'_>, _: &'static PlanPolicy) -> Result<ParsedPlan<Self::Facts>> {
        let examined = measured_rows(probe.text)?;
        let cost = f64::from(examined);
        let root = PlanNode {
            id: 1,
            names: Default::default(),
            op: OPERATOR.into(),
            kind: NodeKind::Other,
            detail: None,
            object: None,
            index: None,
            seek_predicate: None,
            predicate: None,
            est_rows: cost,
            est_executions: 1.0,
            act_rows: None,
            act_executions: None,
            rows_read: None,
            table_rows: None,
            subtree_cost: cost,
            self_cost: 0.0,
            act_time_ms: None,
            runtime: None,
            warnings: Vec::new(),
            props: Default::default(),
            facts: Default::default(),
            children: Vec::new(),
        };
        Ok(ParsedPlan {
            plan: PortablePlan {
                engine: SEVENTH,
                kind: PlanKind::Estimated,
                statement: None,
                total_cost: cost,
                root,
                warnings: Vec::new(),
                index_hints: Vec::new(),
                props: Default::default(),
                facts: Default::default(),
                raw: None,
                insights: None,
                view: None,
            },
            native: Some(FixtureSeventhPlanFacts { node: 1, examined }),
        })
    }

    fn redact_raw(&self, text: &str, _: &'static PlanPolicy) -> Result<Option<String>> {
        Ok(Some(format!("{RAW_PREFIX}{}", measured_rows(text)?)))
    }
}

static CODECS: [CodecRegistration<FixtureSeventhPlanFacts>; 1] = [CodecRegistration {
    requires_statement_binding: false,
    tag: FORMAT,
    label: catalog_key!("engine.plans.format.culprit"),
    priority: 1,
    detect: |probe| Ok(if probe.text.starts_with(RAW_PREFIX) { Claim::Match } else { Claim::NoMatch }),
    preflight: |probe| measured_rows(probe.text).map(|_| ()),
    codec: Some(&FixtureCodec),
}];

static HOOKS: PlanContributions<FixtureSeventhPlanFacts> = PlanContributions {
    runtime_inputs: None,
    project_type_schema: None,
    insights: fixture_insights,
    view: fixture_view,
};

fn fixture_insights(
    input: ContributionInput<'_>,
    facts: Option<&FixtureSeventhPlanFacts>,
    insights: &mut Vec<PlanInsight>,
) -> Result<()> {
    if let Some(facts) = facts {
        insights.push(PlanInsight {
            rule: PlanRuleId::parse(RULE)?,
            area: InsightArea::Query,
            severity: Severity::Medium,
            impact: 0.5,
            fixed_weight: true,
            nodes: vec![input.plan.root.id],
            title: culprit_model::i18n::ReportText::display_only("Fixture access measured"),
            detail: culprit_model::i18n::ReportText::display_only(format!("{} examined", facts.examined)),
            fix: culprit_model::i18n::ReportText::display_only(""),
            fix_sql: None,
            verify: culprit_model::i18n::ReportText::display_only(""),
            index_hint: None,
            scan_context: None,
        });
    }
    Ok(())
}

fn fixture_view(_: ContributionInput<'_>, facts: Option<&FixtureSeventhPlanFacts>, view: &mut PlanView) -> Result<()> {
    view.cost_note = facts.map(|_| VIEW_NOTE.to_owned());
    Ok(())
}

#[test]
fn roster_local_codec_and_companion_flow_through_insights_compare_and_exports() {
    let (seventh, other) = rosters();
    let engine = seventh.require(&OWNER).unwrap();
    assert_eq!(engine.grammar().quote_strict("odd\"name").unwrap(), "\"odd\"\"name\"");
    assert!(matches!(seventh.resolve(&OTHER), Err(EngineRefusal::UnknownEngine { .. })));
    assert!(matches!(other.resolve(&OWNER), Err(EngineRefusal::UnknownEngine { .. })));

    let registrations = [PlanRegistration {
        id: &OWNER,
        policy: Box::leak(Box::new(engine.plan_policy())),
        codecs: &CODECS,
        deadlocks: &[],
        events: &[],
        hooks: Some(&HOOKS),
    }];
    let scope: PlanScope<'_, FixtureSeventhPlanFacts, ()> =
        PlanScope { registrations: &registrations, admission: Some(&seventh) };
    let other_scope = PlanScope { registrations: culprit_portable_roster::PLAN_REGISTRATIONS, admission: Some(&other) };
    let sqlite =
        read_plan_in("QUERY PLAN\n|--SCAN orders", PlanSource::Hint(&OTHER), true, other_scope, |_, _| {}).unwrap();
    assert_eq!(sqlite.engine_id(), &OTHER);
    let sqlite_saved = sqlite.encode_wire().unwrap();
    assert!(matches!(
        read_plan_in(std::str::from_utf8(&sqlite_saved).unwrap(), PlanSource::Detect, true, scope, |_, _| {}),
        Err(PlanReadError::Refused(EngineRefusal::UnknownEngine { .. })),
    ));

    let before_text = "FIXTURE PLAN 42";
    let detected = detect_in(before_text, PlanSource::Detect, true, scope).unwrap().unwrap();
    assert_eq!((detected.owner, detected.tag), (SEVENTH, FORMAT));
    let mut steps = Vec::new();
    let before = read_plan_in(before_text, PlanSource::Detect, true, scope, |step, _| steps.push(step)).unwrap();
    assert_eq!(steps, [PlanReadStep::Codec, PlanReadStep::Insights, PlanReadStep::Presentation]);
    assert_eq!(before.view.as_ref().unwrap().cost_note.as_deref(), Some(VIEW_NOTE));

    let encoded = before.encode_wire().unwrap();
    let mut wire: Value = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(wire["native"], json!({ "engine": SEVENTH, "facts": { "node": 1, "examined": 42 } }));
    let reopened =
        read_plan_in(std::str::from_utf8(&encoded).unwrap(), PlanSource::Retained(&OWNER), true, scope, |_, _| {})
            .unwrap();
    assert_eq!(reopened.native().unwrap().examined, 42);
    assert_eq!(reopened.native().unwrap().node, reopened.root.id);
    let context = PlanViewContext { measurement: None, runs: None, insights: None };
    let advice = insights_in(&reopened, &context, scope).unwrap();
    let insight = advice.items.iter().find(|item| item.rule.as_str() == RULE).unwrap();
    assert_eq!(insight.detail, "42 examined");

    let after = read_plan_in("FIXTURE PLAN 56", PlanSource::Detect, true, scope, |_, _| {}).unwrap();
    let pair = ((&before, "Before fixture"), (&after, "After fixture"));
    let diff = compare_in(pair.0, pair.1, CompareCatalogs::default(), scope).unwrap();
    assert!(diff.comparable);
    assert!(diff.same_shape);
    assert_eq!(diff.matches.len(), 1);
    assert_eq!(diff.cost_ratio, Some(56.0 / 42.0));
    let options = ExportOptions::for_local_reader();
    let markdown = export_plan_in(&reopened, "Fixture plan", ExportFormat::Markdown, &options, TIME, scope).unwrap();
    assert!(markdown.contents.contains(OPERATOR));
    let comparison =
        export_diff_in(pair.0, pair.1, CompareCatalogs::default(), ExportFormat::Markdown, &options, TIME, scope)
            .unwrap();
    assert!(comparison.contents.contains("Before fixture"));
    assert!(comparison.contents.contains("After fixture"));
    let native =
        export_plan_in(&before, "Fixture plan", ExportFormat::Native, &ExportOptions::default(), TIME, scope).unwrap();
    assert_eq!(native.contents, before_text);

    // Registration of a codec does not make its engine a member of another operation's roster.
    let excluded = PlanScope { admission: Some(&other), ..scope };
    assert!(matches!(excluded.open(&before), Err(EngineRefusal::UnknownEngine { .. })));
    assert!(read_plan_in(before_text, PlanSource::Detect, true, excluded, |_, _| {}).is_err());

    // A recognized but foreign companion is invalid even with both owners admitted.
    wire["native"]["engine"] = json!(OTHER);
    let both = Roster::new([engine.spec(), other.require(&OTHER).unwrap().spec()], &[]).unwrap();
    let both_scope = PlanScope { admission: Some(&both), ..scope };
    assert!(matches!(
        read_plan_in(&wire.to_string(), PlanSource::Retained(&OWNER), true, both_scope, |_, _| {
            panic!("a mismatched companion must be rejected before selecting policy")
        }),
        Err(PlanReadError::Invalid(_)),
    ));
}

mod evidence {
    use culprit_model::{EngineOwners, Severity, catalog_key};

    use culprit_check_kit::{
        Check, CheckDecl, Contributions, Decision, Diagnosis, Evidence, MetricEvidence, MetricValue, Scan, SharedCheck,
        Tense, Verdict, Wording, Words, check,
        engine_policy::{AnalysisPolicies, EngineAnalysisPolicy},
        evidence::RateBasis,
        sections::{SectionDecl, generic},
    };
    use culprit_checks::repeated_request::RepeatedRequestDiagnosis;
    use culprit_model::{
        Capability, Coverage, DatabaseIdentity, Environment, LocalizedText, SectionBody, SectionCell,
        SectionProvenance, SectionStatus, SectionValue, ServerInfo, SnapshotBase, SnapshotBaseFields, Source, SourceId,
        SourceState, Unit, UtcInstant, WorkloadKind,
        coverage::StateSourceCoverage,
        finding::{Actionability, Category, Confidence, FindingFacts, Subject, SubjectKind},
        i18n::{Arg, LanguageContext, format_message},
        time::SourceContinuity,
        workload::{QueryStat, RequestEvidence, Workload},
    };
    use culprit_protocol::{
        CapturedRead, CapturedReadFields, CollectionDescriptionFields, CollectionTarget, EngineTypes, ObservationFrame,
        Sample, SourcePartition,
    };

    use super::*;

    const SCAN_ID: &str = "00000000-0000-0000-0000-000000000007";
    const SOURCE: Source = Source {
        name: "fixture count",
        reads: catalog_key!("engine.query_log.source.reads"),
        delivers: &[],
        needs: &[],
    };
    const MEASUREMENT: &str = "rows_read";
    culprit_check_kit::check_list! {
        /// The checks that only this engine needs. Core doesn't know it, so it has no row for them.
        enum SeventhCheck {
            MeasuredAccess = "fixture-measured-access",
        }
    }

    /// The owner asks for the shared check it has evidence for, without a change to any shared package.
    static POLICY: EngineAnalysisPolicy = EngineAnalysisPolicy {
        opt_in_checks: &[SharedCheck::RepeatedRequest],
        ..EngineAnalysisPolicy::default_for(&OWNER)
    };

    /// Owner-local ICU templates for the seventh engine; omitted locales fall back to English.
    fn seventh_say(key: &str, args: &[(&str, Arg)]) -> String {
        let ctx = LanguageContext::current();
        let lang = ctx.language();
        let template = match (lang.code.as_str(), key) {
            ("fr", "fixture.measured_access.summary") => {
                "{rows, plural, =0 {La source de test a mesuré zéro ligne.} one {La source de test a mesuré # ligne.} other {La source de test a mesuré # lignes.}}"
            }
            ("fr", "fixture.measured_access.metric") => "Lignes lues",
            (_, "fixture.measured_access.summary") => {
                "{rows, plural, =0 {The fixture measured zero rows.} one {The fixture measured # row.} other {The fixture measured # rows.}}"
            }
            (_, "fixture.measured_access.metric") => "Rows read",
            _ => return key.to_owned(),
        };
        format_message(template, args, lang)
    }

    struct SeventhEngine;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, EngineOwners)]
    #[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = SEVENTH)]
    struct SeventhRow {
        rows_read: u32,
    }

    impl EngineTypes for SeventhEngine {
        type Row = SeventhRow;
        type Scope = ();
        type Target = ();
        type Dataset = String;
    }

    fn instant() -> UtcInstant {
        UtcInstant::parse(TIME).unwrap()
    }

    fn capture(identity: DatabaseIdentity) -> CapturedRead<SeventhEngine> {
        let source = SourceId::parse(SOURCE.name).unwrap();
        let coverage: StateSourceCoverage = serde_json::from_value(json!({
            "source": SOURCE.name, "state": "collected", "records": 1, "complete_scope": true,
            "error_code": null, "stopped": null,
        }))
        .unwrap();
        CapturedReadFields {
            description: CollectionDescriptionFields {
                target: CollectionTarget::Database(identity),
                partition: SourcePartition::Target,
                source: source.clone(),
                observation: ObservationFrame::Snapshot {
                    observed_from: instant(),
                    observed_until: UtcInstant::parse("2026-03-01T10:00:01Z").unwrap(),
                    records: 1,
                    sources: vec![coverage],
                },
                continuity: SourceContinuity::Unverified,
                scope: (),
            },
            rows: vec![Sample {
                source,
                key: "one sample".into(),
                observed_at: instant(),
                row: SeventhRow { rows_read: 0 },
            }],
            read_complete: true,
        }
    }

    fn sample_workload() -> Workload {
        Workload {
            population: None,
            population_catalog: None,
            source: "fixture-log".into(),
            kind: Some(WorkloadKind::QueryLog),
            windowed: true,
            log: Some("Fixture".into()),
            window_start: Some("2026-03-01T09:00:00Z".into()),
            window_end: Some(TIME.into()),
            window_hours: Some(1.0),
            total_time_ms: 420.0,
            total_cpu_ms: None,
            total_executions: 140.0,
            query_count: 1.0,
            recorded_totals: None,
            contributors: None,
            queries: vec![QueryStat {
                recompile_on_execution: None,
                native_identity: None,
                native_plan_identity: None,
                statement: None,
                requests: Some(RequestEvidence {
                    requests: 12,
                    repeated_requests: 5,
                    most_calls: 14,
                    sample_truncated: false,
                }),
                resolved_write_target: None,
                id: "q-orders".into(),
                query_hash: None,
                text: "SELECT id FROM orders WHERE customer_id = ?".into(),
                text_is_cut: false,
                parameters: None,
                object_name: None,
                executions: 140.0,
                total_time_ms: 420.0,
                mean_time_ms: 3.0,
                max_time_ms: None,
                stddev_time_ms: None,
                cpu_time_ms: None,
                rows: Some(140.0),
                logical_reads: None,
                physical_reads: None,
                temporary_work: None,
                first_seen: None,
                last_seen: None,
                plans: Vec::new(),
                variant_family: None,
                plan: None,
                waits: Vec::new(),
                waits_coverage: None,
                trend: None,
                spread: None,
                costs: None,
                rows_affected: None,
                plan_id: None,
                plan_history: None,
            }],
            timeline: None,
            untracked_time_ms: None,
            hourly_time_ms: None,
            min_logged_ms: None,
            history_inputs: Vec::new(),
            counter_set: None,
            eviction_rounds: None,
            source_label: None,
        }
    }

    fn snapshot(identity: DatabaseIdentity, coverage: Coverage) -> SnapshotBase {
        SnapshotBase::assemble(
            SnapshotBaseFields {
                id: SCAN_ID.into(),
                connection: "fixture".into(),
                environment: Environment::Development,
                taken_at: instant(),
                duration_ms: 10.0,
                server: ServerInfo {
                    engine: SEVENTH,
                    product: "fixture-db".into(),
                    version: "1.0".into(),
                    edition: None,
                    cloud: None,
                    platform: None,
                    database: "orders".into(),
                    database_size_bytes: None,
                    started_at: None,
                    read_only_session: true,
                    capabilities: vec![Capability::QueryLog],
                    missing: Vec::new(),
                },
                identity: Some(identity),
                runtime_populations: None,
                workload: Some(sample_workload()),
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
                deadlocks: Default::default(),
                evictions_before: None,
                sizes_before: None,
                scan_request: None,
                notes: Vec::new(),
                sources: Vec::new(),
                closed: Vec::new(),
            },
            coverage,
        )
        .unwrap()
    }

    struct MeasuredAccessCase<'s> {
        database: &'s str,
        rows: f64,
    }

    struct MeasuredAccessCheck(CheckDecl);

    impl Diagnosis for MeasuredAccessCheck {
        type Case<'s> = MeasuredAccessCase<'s>;

        fn declaration(&self) -> &CheckDecl {
            &self.0
        }

        fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<MeasuredAccessCase<'s>>>> {
            let measurement = scan
                .sections()
                .iter()
                .find(|section| section.header.id == "fixture-measurement")
                .and_then(|section| section.body.values.iter().find(|value| value.key == MEASUREMENT));
            let Some(SectionCell::Number { value: rows, unit: Unit::Count }) = measurement.map(|value| &value.cell)
            else {
                return Ok(Vec::new());
            };
            let database = &scan.server().database;
            Ok(vec![Decision {
                case: MeasuredAccessCase { database, rows: *rows },
                subject_key: database.clone(),
                subject: Subject { kind: SubjectKind::Database, name: database.clone() },
                evidence: Evidence {
                    metrics: vec![MetricEvidence {
                        key: None,
                        value: MetricValue::Number { value: *rows, unit: Unit::Count },
                    }],
                    ..Default::default()
                },
                facts: FindingFacts::default(),
                rate_basis: RateBasis::CounterHours(24.0),
                tense: Tense::Historical,
            }])
        }

        fn verdict(&self, _: &MeasuredAccessCase<'_>) -> Verdict {
            Verdict {
                severity: Severity::Low,
                confidence: Confidence::High,
                actionability: Actionability::History,
                category: Category::Queries,
            }
        }

        fn word(&self, wording: &Wording<'_>, case: &MeasuredAccessCase<'_>) -> Words {
            Words {
                title: wording.qualified_name(&[case.database]),
                summary: seventh_say("fixture.measured_access.summary", &[("rows", Arg::from(case.rows))]),
                metric_labels: vec![seventh_say("fixture.measured_access.metric", &[])],
                ..Default::default()
            }
        }
    }

    check!(MeasuredAccessCheck);

    #[test]
    fn typed_capture_drives_analyze_checks_and_localized_templates_for_an_external_owner() {
        let (seventh, other) = rosters();
        let identity = DatabaseIdentity::server(SEVENTH, "orders", "fixture.invalid", 1000, None);
        let original = capture(identity.clone());
        let serialized = serde_json::to_value(&original).unwrap();
        assert_eq!(serialized["rows"][0]["row"]["rows_read"], 0);
        let captured = serde_json::from_value::<CapturedRead<SeventhEngine>>(serialized).unwrap();
        assert_eq!(captured, original);
        captured.admit_in(&seventh).unwrap();
        assert!(captured.admit_in(&other).is_err());
        let mislabeled = capture(DatabaseIdentity::server(OTHER, "orders", "fixture.invalid", 1000, None));
        assert!(mislabeled.admit_in(&other).is_err());

        let mut coverage = Coverage::default();
        coverage.recorded(&SOURCE, SourceState::Collected, None);
        let sources = [captured.description.source.clone()];
        let declaration = SectionDecl { id: "fixture-measurement", sources: &sources, public_fields: &[MEASUREMENT] };
        let input = declaration.header(
            LocalizedText::engine("Fixture count"),
            SectionProvenance {
                engine: SEVENTH,
                scan_id: Some(SCAN_ID.into()),
                database: Some(identity.clone()),
                taken_at: instant(),
            },
            &coverage,
            Some(captured.rows.len().try_into().unwrap()),
            Vec::new(),
        );
        let value = f64::from(captured.rows[0].row.rows_read);
        let section = generic(
            input,
            SectionBody {
                values: vec![
                    SectionValue {
                        key: MEASUREMENT.into(),
                        label: LocalizedText::engine("Rows read"),
                        cell: SectionCell::Number { value, unit: Unit::Count },
                    },
                    SectionValue {
                        key: "private".into(),
                        label: LocalizedText::engine("Private"),
                        cell: SectionCell::Text { text: LocalizedText::engine("Unpublished") },
                    },
                ],
                ..Default::default()
            },
        );
        assert_eq!(section.header.status, SectionStatus::Collected);
        assert_eq!(section.header.observed_rows, Some(1));
        assert_eq!(section.body.values.len(), 1);
        let contributions = Contributions { sections: vec![section], ..Default::default() };
        let base = snapshot(identity, coverage);
        let policies = AnalysisPolicies::default().with_entry(&POLICY).unwrap();
        let scan = culprit_checks::open_scan(&seventh, &base, &contributions, &policies).unwrap();
        assert!(culprit_checks::open_scan(&other, &base, &contributions, &policies).is_err());

        let measured = MeasuredAccessCheck(CheckDecl::new(
            SeventhCheck::MeasuredAccess,
            Category::Queries,
            culprit_check_kit::who::MEASURED_STATEMENT,
            &[culprit_check_kit::evidence::requirements::Requirement::Source(SOURCE.name)],
            || culprit_check_kit::CheckText {
                title: "Measured access".into(),
                description: "Reports evidence from the extra registered owner.".into(),
            },
        ));
        assert!(measured.0.can_assess_absence(&scan));
        let duplicate_slot = MeasuredAccessCheck(measured.0.clone());
        let repeated = RepeatedRequestDiagnosis;
        let checks: [&dyn Check; 3] = [&measured, &duplicate_slot, &repeated];

        // Foreign roster cannot analyze a seventh-engine scan.
        assert!(culprit_checks::analyze(&scan, &other, &checks).is_err());

        // English: both the seventh engine's check and the portable check emit findings; duplicate IDs run once.
        let mut english =
            LanguageContext::english().run(|| culprit_checks::analyze(&scan, &seventh, &checks)).unwrap().listed;
        culprit_checks::rank_findings(&mut english);
        assert_eq!(english.len(), 2);
        let en_portable = english.iter().find(|f| f.check.as_str() == "repeated-request").unwrap();
        let en_seventh = english.iter().find(|f| f.check.as_str() == "fixture-measured-access").unwrap();
        assert_eq!(en_seventh.id.as_str(), "fixture-measured-access:orders");
        assert_eq!(en_seventh.title, "\"orders\"");
        assert_eq!(en_seventh.summary, "The fixture measured zero rows.");
        assert_eq!(en_seventh.metrics[0].label, "Rows read");
        assert_eq!(en_seventh.metrics[0].value, 0.0);
        assert!(en_portable.title.contains("5 logged requests"));

        // French: explicit LanguageContext localizes both portable and owner-local ICU templates.
        let fr = LanguageContext::try_new("fr").expect("French catalog compiled in");
        let french = fr.run(|| culprit_checks::analyze(&scan, &seventh, &checks)).unwrap().listed;
        assert_eq!(french.len(), 2);
        let fr_portable = french.iter().find(|f| f.check.as_str() == "repeated-request").unwrap();
        let fr_seventh = french.iter().find(|f| f.check.as_str() == "fixture-measured-access").unwrap();
        assert_eq!(fr_seventh.summary, "La source de test a mesuré zéro ligne.");
        assert_eq!(fr_seventh.metrics[0].label, "Lignes lues");
        assert_ne!(fr_portable.title, en_portable.title);
        assert!(fr_portable.title.contains("5 requêtes"));

        // German: portable catalog localizes in German while the seventh engine falls back to English.
        let de = LanguageContext::try_new("de").expect("German catalog compiled in");
        let german = de.run(|| culprit_checks::analyze(&scan, &seventh, &checks)).unwrap().listed;
        let de_portable = german.iter().find(|f| f.check.as_str() == "repeated-request").unwrap();
        let de_seventh = german.iter().find(|f| f.check.as_str() == "fixture-measured-access").unwrap();
        assert_eq!(de_seventh.summary, "The fixture measured zero rows.");
        assert!(de_portable.title.contains("5 protokollierten Anfragen"));

        // Explicit LanguageContext never leaks state after exit.
        assert_eq!(LanguageContext::current().code(), "en");
        let absent = Contributions::default();
        let empty_scan = culprit_checks::open_scan(&seventh, &base, &absent, &policies).unwrap();
        let only_portable = culprit_checks::analyze(&empty_scan, &seventh, &[&measured]).unwrap();
        assert!(only_portable.listed.is_empty());
    }
}
