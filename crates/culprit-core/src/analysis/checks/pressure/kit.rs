//! Compose native facts at the report boundary; checks borrow only evidence from the selected scan.

use culprit_check_kit::{CheckDecl, Decision, MetricEvidence, MetricValue, Scan, ScoreBasis, Verdict, Words};
use culprit_model::{
    EngineRefusal, Metric, MetricKey, Result, SectionProvenance, SourceOutcome, SourceState, Unit,
    coverage::source_outcome, parse_utc_instant, workload::Workload,
};

pub(crate) struct ScanEvidence<T> {
    origin: SectionProvenance,
    payload: T,
}

impl<T> ScanEvidence<T> {
    /// The caller projects the origin from the capture that supplied this evidence.
    pub(crate) fn new(origin: SectionProvenance, payload: T) -> Self {
        Self { origin, payload }
    }

    pub(crate) fn open(&self, scan: &Scan<'_>) -> Result<&T> {
        let fields = scan.base().fields();
        verify_origin(&self.origin, &scan.engine().id(), &fields.id, fields.identity.as_ref(), &fields.taken_at)?;
        Ok(&self.payload)
    }
}

fn verify_origin(
    origin: &SectionProvenance,
    engine: &culprit_model::EngineId,
    scan_id: &str,
    database: Option<&culprit_model::DatabaseIdentity>,
    taken_at: &culprit_model::UtcInstant,
) -> Result<()> {
    if &origin.engine != engine
        || origin.scan_id.as_deref() != Some(scan_id)
        || origin.database.as_ref() != database
        || parse_utc_instant(origin.taken_at.as_str())? != parse_utc_instant(taken_at.as_str())?
    {
        return Err(EngineRefusal::InvalidSource.into());
    }
    Ok(())
}

pub(crate) fn number(key: &str, value: f64, unit: Unit) -> MetricEvidence {
    MetricEvidence {
        key: Some(MetricKey::parse(key).expect("a valid check metric key")),
        value: MetricValue::Number { value, unit },
    }
}

pub(crate) fn text(key: &str, value: String) -> MetricEvidence {
    MetricEvidence {
        key: Some(MetricKey::parse(key).expect("a valid check metric key")),
        value: MetricValue::Text(value),
    }
}

pub(crate) fn complete_workload<P, C, V, W, T>(
    workload: &culprit_model::workload::Workload<P, C, V, W, T>,
    sources: &[SourceOutcome],
) -> bool {
    !source_outcome(sources, workload.evidence_source())
        .is_some_and(|outcome| matches!(outcome.state, SourceState::Partial | SourceState::Unavailable))
        && !workload
            .population_catalog
            .as_ref()
            .is_some_and(|catalog| catalog.is_valid() && !catalog.has_complete_membership())
}

pub(crate) fn assesses_all(
    scan: &Scan<'_>,
    source: Option<&str>,
    measured: impl Fn(&culprit_model::workload::QueryStat) -> bool,
) -> bool {
    let fields = scan.base().fields();
    let Some(workload) = fields.workload.as_ref() else { return false };
    let failed = source
        .and_then(|source| source_outcome(&fields.sources, source))
        .is_some_and(|outcome| matches!(outcome.state, SourceState::Partial | SourceState::Unavailable));
    !failed
        && complete_workload(workload, &fields.sources)
        && !workload.queries.is_empty()
        && workload.queries.iter().all(measured)
}

/// Adapt shared decisions while the existing pipeline still publishes Core findings.
pub(crate) fn legacy<C>(
    decl: &CheckDecl,
    mut decision: Decision<C>,
    verdict: Verdict,
    mut words: Words,
) -> crate::Finding {
    words.apply_evidence(&mut decision.evidence).expect("one wording per evidence row");
    if let Some(name) = words.subject_name {
        decision.subject.name = name;
    }
    let mut result =
        crate::analysis::support::finding(decl.id.as_str(), &decision.subject_key, verdict.category, decision.subject);
    let mut facts = decision.facts;
    facts.refine_role = decl.refine_role.or(facts.refine_role).or(result.facts.refine_role);
    facts.signal_slot = decl.dashboard_slot.or(facts.signal_slot).or(result.facts.signal_slot);
    facts.explains_elapsed_time =
        decl.explains_elapsed_time.or(facts.explains_elapsed_time).or(result.facts.explains_elapsed_time);
    result.facts.base = facts;
    result.severity = verdict.severity;
    result.confidence = verdict.confidence;
    result.actionability = verdict.actionability;
    let impact = decision.evidence.impact;
    result.impact.score = match impact.score {
        ScoreBasis::Severity => crate::analysis::support::base_score(verdict.severity),
        ScoreBasis::DatabaseTimeShare(share) => crate::analysis::support::score_for_share(share),
        ScoreBasis::Explicit(score) => score,
    };
    result.impact.db_time_share = impact.db_time_share;
    result.impact.time_ms_per_day = impact.time_ms_per_day;
    if words.impact_label_key.is_empty() {
        result.impact.set_label(words.impact_label);
    } else {
        result.impact.set_keyed_label(&words.impact_label_key, words.impact_label);
    }
    result.title = words.title;
    result.summary = words.summary;
    result.metrics = decision
        .evidence
        .metrics
        .into_iter()
        .zip(words.metric_labels)
        .map(|(metric, label)| {
            let mut result = match metric.value {
                MetricValue::Number { value, unit } => Metric::new(label, value, unit),
                MetricValue::Text(text) => Metric::text(label, text),
            };
            if let Some(key) = metric.key {
                result = result.keyed(key.as_str());
            }
            result
        })
        .collect();
    result.queries = decision.evidence.queries;
    result.verification_basis = decision.evidence.verification_basis;
    result.last_seen = decision.evidence.last_seen.map(|time| time.as_str().to_owned());
    result.inactive = decision.evidence.inactive;
    result.fix = words.fix;
    result.verify = words.verify;
    result.caveats = words.caveats;
    result
}

/// The same application population as the old check iterator, using the admitted grammar.
pub(crate) fn app_queries(
    workload: &Workload,
    engine: culprit_model::Engine,
) -> impl Iterator<Item = &culprit_model::workload::QueryStat> {
    let monitoring_relations = engine.spec().unqualified_monitoring_relations();
    workload.queries.iter().filter(move |query| {
        let text = &query.text;
        !crate::analysis::support::is_monitoring_text(text)
            && !(!monitoring_relations.is_empty()
                && !text.contains('"')
                && text.to_ascii_lowercase().contains("pg_")
                && crate::sql::tables_in_for_grammar(text, engine.grammar())
                    .iter()
                    .any(|table| monitoring_relations.contains(&table.as_str())))
    })
}

pub(crate) fn statement_evidence(
    workload: &crate::Workload,
    query: &crate::QueryStat,
    severity: culprit_model::Severity,
) -> culprit_check_kit::Evidence {
    let share = workload.statement_share(query).min(1.0);
    let per_day_ms = if workload.scans_of(query).is_some() {
        workload.statement_time_per_day(query)
    } else {
        workload.per_day_measured(query.total_time_ms).filter(|_| workload.runs_per_day_of(query).is_some())
    };
    culprit_check_kit::Evidence {
        impact: culprit_check_kit::ImpactEvidence {
            score: ScoreBasis::Explicit(
                crate::analysis::support::score_for_share(share).max(crate::analysis::support::base_score(severity)),
            ),
            db_time_share: Some(share),
            time_ms_per_day: per_day_ms,
        },
        queries: crate::analysis::support::query_refs(&[query]),
        last_seen: query.last_seen.as_deref().and_then(|at| culprit_model::UtcInstant::parse(at).ok()),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{DatabaseIdentity, EngineId, UtcInstant};

    #[test]
    fn native_evidence_must_match_the_scan_id_database_engine_and_instant() {
        let engine = EngineId::from_static("postgres");
        let database = DatabaseIdentity::server(engine.clone(), "orders", "db.example", 5432, None);
        let at = UtcInstant::parse("2026-02-01T22:00:00Z").unwrap();
        let other_instant = UtcInstant::parse("2026-02-01T22:00:01Z").unwrap();
        let origin = SectionProvenance {
            engine: engine.clone(),
            scan_id: Some("first".into()),
            database: Some(database.clone()),
            taken_at: UtcInstant::parse("2026-02-02T00:00:00+02:00").unwrap(),
        };

        assert!(verify_origin(&origin, &engine, "first", Some(&database), &at).is_ok());
        let other_engine = EngineId::from_static("mysql");
        let other_database = DatabaseIdentity { database: "billing".into(), ..database.clone() };
        for (engine, id, database, at) in [
            (&other_engine, "first", Some(&database), &at),
            (&engine, "second", Some(&database), &at),
            (&engine, "first", Some(&other_database), &at),
            (&engine, "first", None, &at),
            (&engine, "first", Some(&database), &other_instant),
        ] {
            assert!(verify_origin(&origin, engine, id, database, at).is_err());
        }
    }
}
