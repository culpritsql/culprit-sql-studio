//! Import evidence for a digest comparison, never content to publish. A baseline can be supplied by
//! another machine. It has no authority to name new product SQL, checks, or public finding aliases.

use crate::reports;
use culprit_model::reports::digest::{Digest, DigestCounts, DigestFinding, PlanBaseline};
use culprit_model::{
    CheckId, FindingId, Roster, Severity, UtcInstant,
    error::{Error, Result},
    finding::{Actionability, VerificationBasis},
    identity::DatabaseIdentity,
    t,
    time::MeasurementContext,
    workload::family::StatementId,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug)]
pub(super) enum PriorInput {
    Scan(reports::SavedDocument),
    Digest(Box<Digest>),
}

/// Both the CLI's rendered SQL and the typed wire representation are irrelevant to comparison.
/// Skip every presentation-only branch, including nested detail SQL, when decoding the evidence.
#[derive(Deserialize)]
struct PriorDigest {
    database: String,
    taken_at: UtcInstant,
    counts: DigestCounts,
    findings: Vec<PriorFinding>,
    #[serde(default)]
    unlisted: Vec<FindingId>,
    identity: Option<DatabaseIdentity>,
    measurement: Option<MeasurementContext>,
}

#[derive(Deserialize)]
struct PriorFinding {
    id: FindingId,
    check: CheckId,
    severity: Severity,
    actionability: Actionability,
    verification_basis: VerificationBasis,
    #[serde(default)]
    queries: Vec<String>,
    plan_baseline: Option<PlanBaseline>,
    #[serde(default)]
    recorded_work: Option<StatementId>,
    count: Option<f64>,
}

impl PriorFinding {
    fn into_comparison(self) -> DigestFinding {
        DigestFinding {
            id: self.id.into_string(),
            check: self.check.into_string(),
            severity: self.severity,
            actionability: self.actionability,
            verification_basis: self.verification_basis,
            queries: self.queries,
            plan_baseline: self.plan_baseline,
            recorded_work: self.recorded_work,
            count: self.count,
            title: String::new(),
            impact: String::new(),
            db_time_share: None,
            was: None,
            note: None,
            also: Vec::new(),
            detail: None,
            count_since: None,
        }
    }
}

impl PriorDigest {
    fn into_comparison(self) -> Result<Digest> {
        let mut ids = BTreeSet::new();
        for row in &self.findings {
            if !ids.insert(row.id.as_str())
                || row.count.is_some_and(|count| count < 0.0)
                || row.queries.iter().any(|id| id.trim().is_empty() || id.chars().any(char::is_control))
                || row.plan_baseline.as_ref().is_some_and(|plan| {
                    row.queries.as_slice() != [plan.query.as_str()]
                        || plan.mean_ms < 0.0
                        || UtcInstant::parse(&plan.observed_until).is_err()
                })
            {
                return Err(Error::invalid(t!("collection.invalid_source")));
            }
        }
        Ok(Digest {
            database: self.database,
            taken_at: self.taken_at.into_string(),
            counts: self.counts,
            identity: self.identity,
            measurement: self.measurement,
            findings: self.findings.into_iter().map(PriorFinding::into_comparison).collect(),
            unlisted: self.unlisted,
            ..Digest::default()
        })
    }
}

/// A report or snapshot follows the ordinary admitted file loader.
pub(super) fn read_digest(path: &Path) -> Result<PriorInput> {
    let document = reports::read_saved_document(path)?;
    let value = &document.value;
    if value.get("snapshot").is_some() || value.get("counts").is_none() || value.get("findings").is_none() {
        return Ok(PriorInput::Scan(document));
    }
    let prior: PriorDigest = serde_json::from_value(document.value).map_err(|e| {
        Error::invalid(t!(
            "engine.reporting.not_a_digest",
            file = path.display().to_string(),
            why = culprit_plans::json_parse_message(&e, None).render()
        ))
    })?;
    prior.into_comparison().map(Box::new).map(PriorInput::Digest)
}

/// Only fixed rows originate from the previous digest. Replace their selectors and text with
/// local ordinals and registered check labels. No previous query or plan is needed after comparison.
pub(super) fn publish_fixed(digest: &mut Digest, roster: &Roster) {
    let Some(changes) = digest.since.as_mut().filter(|changes| !changes.fixed.is_empty()) else {
        return;
    };
    let labels: BTreeMap<_, _> = culprit_core::analysis::infos_in(&[], roster)
        .into_iter()
        .map(|info| (info.id.into_string(), info.title))
        .collect();
    for (index, row) in changes.fixed.iter_mut().enumerate() {
        let (check, title) = labels
            .get_key_value(&row.check)
            .map(|(check, title)| (check.as_str(), title.as_str()))
            .unwrap_or(("finding", culprit_model::REDACTED_PLACEHOLDER));
        row.check = check.to_owned();
        row.id = format!("{check}:fixed-{}", index + 1);
        row.title = title.to_owned();
        row.impact = culprit_model::REDACTED_PLACEHOLDER.to_owned();
        row.queries.clear();
        row.plan_baseline = None;
    }
}
