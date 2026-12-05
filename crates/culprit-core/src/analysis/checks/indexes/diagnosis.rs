//! Adapter for the index diagnoses during the split between portable and native catalog evidence.

use crate::{CheckEngines, CheckPlans, EngineAccess, Finding, IndexStat, SnapshotDraft as Snapshot};
use culprit_check_kit::{self as kit, CheckDecl, Decision, MetricValue, Scan, ScoreBasis, Tense, Words};
use culprit_model::{EngineRefusal, Metric};

pub(crate) fn index_subject_key(index: &IndexStat) -> String {
    format!("{}.{}.{}", index.schema, index.table, index.name)
}

pub(crate) use culprit_check_kit::index_columns_subject_key;

/// The admitted companions belong to the same scan as the portable facts. They supply native index shape,
/// complete read-member scope and attached plan admission to decision code only.
#[derive(Clone, Copy)]
pub struct IndexEvidence<'s>(&'s crate::analysis::portable::ScanInputs<'s>);

impl<'s> IndexEvidence<'s> {
    pub(crate) fn from_inputs(inputs: &'s crate::analysis::portable::ScanInputs<'s>) -> Self {
        Self(inputs)
    }

    pub(crate) fn for_scan(self, scan: &Scan<'_>) -> kit::Result<(&'s Snapshot, EngineAccess, CheckPlans<'s>)> {
        let source = self.0.source();
        let snapshot = source.wire();
        let base = scan.base().fields();
        if !std::ptr::eq(scan.base(), self.0.base())
            || base.id.as_str() != snapshot.id.as_str()
            || base.taken_at.as_str() != snapshot.taken_at.as_str()
            || base.identity != snapshot.identity
            || scan.engine().id() != source.engine().id()
            || !std::ptr::eq(scan.engine().spec(), source.engine().spec())
        {
            return Err(EngineRefusal::InvalidSource.into());
        }
        Ok((snapshot, EngineAccess::admitted(source.engine()), CheckEngines::Admitted(source.roster()).plans()))
    }
}

pub(crate) use culprit_check_kit::index_findings::{IndexCase, IndexDecision, IndexMetric};

pub(crate) fn legacy_finding<C>(
    declaration: &CheckDecl,
    decision: Decision<IndexCase<C>>,
    word: impl FnOnce(&C) -> Words,
) -> Finding {
    let words = decision.case.words(word);
    let verdict = decision.case.verdict;
    let evidence = decision.evidence;
    let mut facts = decision.facts;
    declaration.apply_facts(&mut facts);
    let mut finding = crate::analysis::support::finding_with_facts(
        &declaration.id,
        &decision.subject_key,
        verdict.category,
        decision.subject,
        facts,
    );
    finding.severity = verdict.severity;
    finding.confidence = verdict.confidence;
    finding.actionability = verdict.actionability;
    finding.queries = evidence.queries;
    finding.verification_basis = evidence.verification_basis;
    finding.inactive = evidence.inactive;
    finding.last_seen = evidence.last_seen.map(|at| at.as_str().to_owned());
    finding.impact.score = match evidence.impact.score {
        ScoreBasis::Severity => crate::analysis::support::base_score(verdict.severity),
        ScoreBasis::DatabaseTimeShare(share) => crate::analysis::support::score_for_share(share),
        ScoreBasis::Explicit(score) => score,
    };
    finding.impact.db_time_share = evidence.impact.db_time_share;
    finding.impact.time_ms_per_day = evidence.impact.time_ms_per_day;
    finding.impact.set_keyed_label(&words.impact_label_key, words.impact_label);
    finding.metrics = evidence
        .metrics
        .into_iter()
        .zip(words.metric_labels)
        .map(|(metric, label)| {
            let mut value = match metric.value {
                MetricValue::Number { value, unit } => Metric::new(label, value, unit),
                MetricValue::Text(text) => Metric::text(label, text),
            };
            if let Some(key) = metric.key {
                value = value.keyed(key.as_str());
            }
            value
        })
        .collect();
    finding.title = words.title;
    finding.summary = words.summary;
    finding.fix = words.fix;
    finding.verify = words.verify;
    finding.caveats = words.caveats;
    finding
}

/// The pre-assembly registry and the kit share the same decisions, verdicts and wording functions.
macro_rules! index_diagnosis {
    ($check:ident, $case:ident, $declaration:ident, $select:ident, $decide:ident, $word:ident, $policy:ident) => {
        pub struct $check<'s> {
            evidence: $crate::analysis::indexes::IndexEvidence<'s>,
            declaration: culprit_check_kit::CheckDecl,
        }

        impl<'s> $check<'s> {
            pub fn bind(evidence: $crate::analysis::indexes::IndexEvidence<'s>) -> Self {
                Self { evidence, declaration: $declaration() }
            }
        }

        impl<'e> culprit_check_kit::Diagnosis for $check<'e> {
            type Case<'s> = $crate::analysis::checks::indexes::diagnosis::IndexCase<$case<'e>>;

            fn declaration(&self) -> &culprit_check_kit::CheckDecl {
                &self.declaration
            }

            fn decide<'s>(
                &self, scan: &culprit_check_kit::Scan<'s>,
            ) -> culprit_check_kit::Result<Vec<culprit_check_kit::Decision<Self::Case<'s>>>> {
                let (snapshot, access, plans) = self.evidence.for_scan(scan)?;
                Ok(index_diagnosis!(@select $select, snapshot, access, plans, $policy)
                    .into_iter().map(|case| $decide(snapshot, case)).collect())
            }

            fn verdict(&self, case: &Self::Case<'_>) -> culprit_check_kit::Verdict {
                case.verdict
            }

            fn word(&self, wording: &culprit_check_kit::Wording<'_>, case: &Self::Case<'_>) -> culprit_check_kit::Words {
                case.words(|value| index_diagnosis!(@word $word, value, wording, $policy))
            }
        }

        culprit_check_kit::diagnose!($check<'_>);
    };
    (@word $word:ident, $case:ident, $wording:ident, plans_ddl) => {
        $word($case, Some($wording))
    };
    (@word $word:ident, $case:ident, $wording:ident, $policy:ident) => {
        { let _ = $wording; $word($case) }
    };
    (@select $select:ident, $snapshot:ident, $access:ident, $plans:ident, admitted) => {
        { let _ = $plans; $select($snapshot, $access) }
    };
    (@select $select:ident, $snapshot:ident, $access:ident, $plans:ident, $policy:ident) => {
        $select($snapshot, $access, $plans)
    };
}
pub(crate) use index_diagnosis;

pub(crate) fn set_label(words: &mut Words, label: String) {
    words.impact_label = label;
    words.impact_label_key.clear();
}

pub(crate) fn share_words(words: &mut Words, impact: &crate::analysis::support::QueryImpact) {
    words.impact_label = crate::analysis::support::share_label(impact.share);
    words.impact_label_key = culprit_model::i18n::catalog_key_text(crate::key!("support.impact.share")).into();
}

fn source_established(scan: &Scan<'_>, source: &str) -> bool {
    culprit_model::coverage::source_outcome(&scan.base().fields().sources, source).is_some_and(|outcome| {
        matches!(outcome.state, culprit_model::SourceState::Collected | culprit_model::SourceState::Empty)
    })
}

pub(crate) fn has_index_catalog(scan: &Scan<'_>) -> bool {
    use crate::source_id;
    // The portable projection alone cannot establish that the native sharding catalog is complete.
    let relevant =
        [source_id::TABLES, source_id::INDEXES, source_id::FOREIGN_KEYS, source_id::COLUMNS, source_id::CATALOG];
    let sources = &scan.base().fields().sources;
    !scan.engine().spec().requires_docdb_sharding_for_index_catalog()
        && relevant.iter().all(|source| {
            culprit_model::coverage::source_outcome(sources, source).is_none_or(|outcome| {
                !matches!(outcome.state, culprit_model::SourceState::Partial | culprit_model::SourceState::Unavailable)
            })
        })
        && (source_established(scan, source_id::CATALOG)
            || (source_established(scan, source_id::TABLES) && source_established(scan, source_id::INDEXES)))
}

pub(crate) fn has_index_history(_scan: &Scan<'_>) -> bool {
    // All-read-member scope and per-member reset clocks live in the bound evidence today.
    // The portable declaration cannot prove absence from base counters alone.
    false
}

pub(crate) fn has_foreign_keys(scan: &Scan<'_>) -> bool {
    source_established(scan, crate::source_id::FOREIGN_KEYS) || source_established(scan, crate::source_id::CATALOG)
}

pub(crate) fn has_plan_evidence(scan: &Scan<'_>) -> bool {
    scan.base()
        .fields()
        .workload
        .as_ref()
        .is_some_and(|work| !work.queries.is_empty() && work.queries.iter().all(|query| query.plan.is_some()))
}

pub(crate) fn has_table_scans(scan: &Scan<'_>) -> bool {
    let tables = &scan.base().fields().tables;
    !tables.is_empty() && tables.iter().all(|table| table.rows.is_some() && table.seq_rows_read.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{index_health, indexes};
    use culprit_check_kit::Contributions;

    #[test]
    fn catalog_index_slots_run_in_order_for_live_and_retained_reports() {
        use crate::analysis::Pipeline;
        use crate::analysis::checks::{BuiltinCheck, builtins};
        use crate::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
        use crate::synthesis_report::RetainedReportParts;
        use crate::{CheckStatus, SourceState};

        let roster = culprit_portable_roster::builtin_roster();
        let engines = CheckEngines::Admitted(&roster);
        let ids = ["duplicate-index", "overlapping-index", "over-indexed"];
        let ordered = builtins()
            .into_iter()
            .filter_map(|slot| {
                let metadata = match slot {
                    BuiltinCheck::Kit(kit) => kit.info_in(engines),
                    BuiltinCheck::Legacy(legacy) => {
                        assert!(!ids.contains(&legacy.info_in(engines).id.as_str()));
                        return None;
                    }
                };
                ids.contains(&metadata.id.as_str()).then(|| metadata.id.to_string())
            })
            .collect::<Vec<_>>();
        assert_eq!(ordered, ids);

        for fixture in [
            include_str!("../../../../../../fixtures/mssql-demo.json"),
            include_str!("../../../../../../fixtures/postgres-demo.json"),
        ] {
            let snapshot: Snapshot = serde_json::from_str(fixture).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            let slots = Contributions::default();
            let pipeline = Pipeline::builtin();
            let replay = |snapshot| {
                culprit_protocol::assemble_report::<RetainedReportParts, _>(
                    ReportInput { snapshot, roster: &roster, owner, contributions: &slots },
                    |input| pipeline.build(input),
                )
                .unwrap()
            };
            let select = |report: &crate::Report| {
                report
                    .findings
                    .iter()
                    .filter(|finding| ids.contains(&finding.check.as_str()))
                    .map(|finding| serde_json::to_value(finding).unwrap())
                    .collect::<Vec<_>>()
            };
            let live = pipeline.run_with_contributions(snapshot.clone(), &roster, owner, &slots).unwrap();
            assert_eq!(select(&live), select(&replay(snapshot.clone())));

            let mut denied = snapshot;
            denied.sources.retain(|source| source.source != crate::source_id::INDEXES);
            denied.sources.push(crate::SourceOutcome {
                source: crate::source_id::INDEXES.into(),
                state: SourceState::Unavailable,
                reason: None,
            });
            assert_eq!(denied.sources.last().unwrap().state, SourceState::Unavailable);
            let live = pipeline.run_with_contributions(denied.clone(), &roster, owner, &slots).unwrap();
            let retained = replay(denied);
            for report in [&live, &retained] {
                assert!(select(report).is_empty());
                assert_eq!(
                    report.assessments.iter().find(|assessment| assessment.check == "duplicate-index").unwrap().status,
                    CheckStatus::Unavailable
                );
            }
        }
    }

    #[test]
    fn index_diagnoses_use_only_their_paired_scan_and_preserve_legacy_findings() {
        let fixture = include_str!("../../../../../../fixtures/mssql-demo.json");
        let snapshot: Snapshot = serde_json::from_str(fixture).unwrap();
        let other: Snapshot = serde_json::from_str(fixture).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let resolved = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let inputs = crate::analysis::portable::ScanInputs::new(resolved).unwrap();
        let other_pair = other.checked_pair().unwrap();
        let evidence = IndexEvidence::from_inputs(&inputs);
        let contributions = Contributions::default();
        let scan = Scan::open(inputs.base(), resolved.engine(), &contributions).unwrap();
        let another = Scan::open(other_pair.base(), resolved.engine(), &contributions).unwrap();
        let access = EngineAccess::admitted(resolved.engine());
        let plans = CheckEngines::Admitted(&roster).plans();

        let [duplicate, overlap, over_indexed] = catalog_checks(resolved, inputs.base()).unwrap();
        let filtered = indexes::FilteredScanDiagnosis::bind(evidence);
        let unused = indexes::UnusedIndexDiagnosis::bind(evidence);
        let foreign_key = indexes::UnindexedFkDiagnosis::bind(evidence);
        let scans = index_health::ScanHeavyDiagnosis::bind(evidence);
        let checks: [(&dyn kit::Check, &dyn crate::Check); 4] = [
            (&filtered, &indexes::FilteredScanCheck),
            (&unused, &indexes::UnusedIndexCheck),
            (&foreign_key, &indexes::UnindexedFkCheck),
            (&scans, &index_health::ScanHeavyCheck),
        ];
        for (check, legacy) in checks {
            let findings = check.run(&scan).unwrap();
            let original = legacy.run_in(&snapshot, access, plans);
            assert_eq!(findings.len(), original.len(), "{:?}", check.declaration().id);
            for (finding, original) in findings.into_iter().zip(original) {
                assert_eq!(serde_json::to_value(finding).unwrap(), serde_json::to_value(original).unwrap());
            }
        }
        let catalog: [&dyn kit::Check; 3] = [&duplicate, &overlap, &over_indexed];
        for check in catalog {
            assert!(check.run(&another).is_err(), "catalog facts belong to the exact scan");
            let expected = run_registered(check.declaration().id.as_str(), &snapshot, access, plans);
            assert_eq!(
                serde_json::to_value(check.run(&scan).unwrap()).unwrap(),
                serde_json::to_value(expected).unwrap()
            );
        }
        let findings = catalog[0].run(&scan).unwrap();
        assert!(!findings.is_empty(), "the fixture has duplicate index evidence");
        assert_eq!(findings[0].facts.fix_kind, Some(crate::FixActionKind::DropIndex));
        assert_eq!(findings[0].facts.index_advice, Some(crate::IndexAdviceRole::Cleanup));
    }

    #[test]
    fn advisor_add_membership_does_not_require_executable_sql() {
        let snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../../fixtures/yugabyte-demo.json")).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&snapshot.server.engine).unwrap();
        let findings = crate::Check::run_in(
            &indexes::FilteredScanCheck,
            &snapshot,
            EngineAccess::admitted(engine),
            CheckEngines::Admitted(&roster).plans(),
        );
        let advice = findings
            .iter()
            .find(|f| f.fix.as_ref().is_none_or(|fix| fix.sql.is_none()))
            .expect("the fixture shows a filtered scan without a script");
        assert_eq!(advice.facts.index_advice, Some(crate::IndexAdviceRole::Add));
        assert_eq!(advice.facts.fix_kind, None);
    }
}

pub(crate) use culprit_checks::indexes::catalog::{KeyLayout, SearchIndex, Usage};

fn layout(index: &IndexStat) -> KeyLayout<'_> {
    match index.docdb.as_ref() {
        Some(docdb) => KeyLayout::HashGroup(&docdb.hash_columns),
        None if index.kind.eq_ignore_ascii_case("lsm") => KeyLayout::Unknown,
        None => KeyLayout::Ordered,
    }
}

pub(crate) fn search_index(index: &IndexStat) -> SearchIndex<'_> {
    SearchIndex {
        schema: &index.schema,
        table: &index.table,
        name: &index.name,
        kind: &index.kind,
        columns: &index.columns,
        include: &index.include,
        opclasses: index.opclasses.as_deref(),
        filter: index.filter.as_deref(),
        filter_facts: index.filter_facts.as_ref(),
        layout: layout(index),
        unique: index.is_unique,
        primary: index.is_primary_key,
        clustered: index.is_clustered,
        disabled: index.is_disabled,
        partition: index.partition_of.is_some(),
        reads: index.reads,
        size: index.size_bytes,
        created: index.created_at_latest.as_deref(),
    }
}

pub(crate) fn search_rows(snapshot: &Snapshot) -> Vec<SearchIndex<'_>> {
    snapshot.indexes.iter().map(search_index).collect()
}

pub(crate) fn usage(snapshot: &Snapshot, profile: &crate::Profile) -> Usage {
    Usage {
        all_read_members: super::index_usage_covers_all_read_members(snapshot),
        watched_days: crate::analysis::support::watched_days_in(snapshot, profile),
    }
}

fn catalog_contribution(
    source: crate::ResolvedSnapshot<'_>,
) -> kit::Result<kit::Contributed<culprit_checks::indexes::CatalogFacts<'_>>> {
    let snapshot = source.wire();
    let access = EngineAccess::admitted(source.engine());
    let rate_days = super::counter_days_for_rate(snapshot);
    let origin = culprit_model::SectionProvenance {
        engine: source.engine().id(),
        scan_id: Some(snapshot.id.clone()),
        database: snapshot.identity.clone(),
        taken_at: culprit_model::UtcInstant::parse(&snapshot.taken_at)?,
    };
    Ok(kit::Contributed::new(
        origin,
        culprit_checks::indexes::CatalogFacts {
            layouts: snapshot.indexes.iter().map(layout).collect(),
            catalog_available: crate::analysis::evidence::index_catalog_in(snapshot, access).is_none(),
            usage: usage(snapshot, access.profile()),
            period: super::wording::CounterPeriod::from_snapshot(snapshot, access).portable(),
            rate_days,
            describe_rate: rate_days
                .is_some_and(|days| super::counters_measure_a_day_in(snapshot, days, access.profile())),
        },
    ))
}

pub(crate) fn catalog_checks<'a>(
    source: crate::ResolvedSnapshot<'a>,
    base: &'a crate::SnapshotBase,
) -> kit::Result<[culprit_checks::indexes::CatalogCheck<'a>; 3]> {
    use culprit_checks::indexes::{CatalogCheck, CatalogRule};
    let facts = catalog_contribution(source)?;
    Ok([
        CatalogCheck::bind(base, facts.clone(), CatalogRule::Duplicate, super::duplicate_index_declaration().id),
        CatalogCheck::bind(
            base,
            facts.clone(),
            CatalogRule::Overlapping,
            crate::analysis::index_health::overlapping_index_declaration().id,
        ),
        CatalogCheck::bind(
            base,
            facts,
            CatalogRule::OverIndexed,
            crate::analysis::index_health::over_indexed_declaration().id,
        ),
    ])
}

pub(crate) fn catalog_check(
    source: crate::ResolvedSnapshot<'_>,
    scan: &Scan<'_>,
    rule: culprit_checks::indexes::CatalogRule,
    declaration: CheckDecl,
) -> kit::Result<Vec<Finding>> {
    let check =
        culprit_checks::indexes::CatalogCheck::bind(scan.base(), catalog_contribution(source)?, rule, declaration.id);
    Ok(culprit_checks::analyze(scan, source.roster(), &[&check])?.into_iter().map(Finding::from).collect())
}

#[cfg(test)]
pub(crate) fn run_registered(
    id: &str,
    snapshot: &Snapshot,
    access: EngineAccess,
    plans: CheckPlans<'_>,
) -> Vec<Finding> {
    let engines = CheckEngines::Admitted(plans.roster());
    crate::analysis::all()
        .into_iter()
        .find(|check| check.info_in(engines).id == id)
        .unwrap()
        .run_in(snapshot, access, plans)
        .unwrap()
}
