//! Verify changes between scans using the evidence available to the checks.
mod coverage;
pub use coverage::{Coverage, PlanRecovery};

use crate::{cause::recorded_work, refine::PortableFacts};
use culprit_model::{
    finding::{Actionability, Finding, RecordedFindingMessages, SubjectKind, VerificationBasis},
    format,
    i18n::{self, ReportText},
    reports::verification::{Verification, VerifiedFinding, VerifyStatus, summary},
    t,
    time::Comparison,
    workload::Workload,
};
use std::collections::{BTreeMap, BTreeSet};

/// Below half the earlier score, report the measured improvement even though the finding remains.
const SMALLER_IMPACT_RATIO: f64 = 0.5;
const MILLIS_PER_HOUR: f64 = 3_600_000.0;

pub enum History<'a> {
    Log(&'a str),
    Window { hours: f64 },
    Totals { hours: f64, source: String },
}

impl<'a, P, C, V, W> From<&'a Workload<P, C, V, W>> for History<'a> {
    fn from(workload: &'a Workload<P, C, V, W>) -> Self {
        let hours = workload.measurement_hours().unwrap_or_default();
        if let Some(log) = &workload.log {
            Self::Log(log)
        } else if workload.is_windowed() {
            Self::Window { hours }
        } else {
            Self::Totals { hours, source: workload.source_name() }
        }
    }
}

impl History<'_> {
    fn note(&self, connection: &str) -> String {
        match self {
            Self::Log(log) => t!("model.verify.still_in_the_log", log = *log),
            Self::Window { hours } => {
                t!("model.verify.still_in_the_window", span = format::duration(hours * MILLIS_PER_HOUR))
            }
            Self::Totals { hours, source } => {
                let connection = if connection.trim().is_empty() { "<connection>" } else { connection };
                t!(
                    "model.verify.still_in_the_totals",
                    source = source,
                    span = format::duration(hours * MILLIS_PER_HOUR),
                    connection = connection
                )
            }
        }
    }
}

/// A scan borrows the ordered findings. Only the chosen display fields enter the result.
pub struct Scan<'a, Facts> {
    pub id: &'a str,
    pub taken_at: &'a str,
    pub connection: &'a str,
    pub findings: Vec<&'a Finding<Facts>>,
    pub history: Option<History<'a>>,
    pub no_workload: Option<&'a str>,
    pub coverage: Coverage<'a>,
}

impl<Facts: PortableFacts> Scan<'_, Facts> {
    fn report_id(&self) -> Option<String> {
        (!self.id.is_empty()).then(|| self.id.to_owned())
    }

    /// Keep a duplicate distinguishable from a missing finding. Neither copy can establish a fix.
    fn by_id(&self) -> BTreeMap<&str, Option<&Finding<Facts>>> {
        let mut index = BTreeMap::new();
        for &finding in &self.findings {
            index.entry(finding.id.as_str()).and_modify(|entry| *entry = None).or_insert(Some(finding));
        }
        index
    }

    /// Several checks say how much of the recorded work a statement did, and one of them speaks for it in each report.
    fn about_the_same_work(&self, finding: &Finding<Facts>) -> Option<&Finding<Facts>> {
        let statement = recorded_work(finding.facts.portable())?;
        self.findings.iter().copied().find(|other| recorded_work(other.facts.portable()) == Some(statement))
    }

    fn still_present_note(&self, was: &Finding<Facts>, now: &Finding<Facts>) -> Option<String> {
        if !now.is_actionable() {
            let kind = match now.actionability {
                Actionability::History => "history",
                _ => "information",
            };
            return Some(t!("model.verify.retained_as_context", kind = kind));
        }
        if !now.queries.is_empty()
            && let Some(history) = &self.history
        {
            return Some(history.note(self.connection));
        }
        let (before, after) = (was.impact.score, now.impact.score);
        // Two checks measure different kinds of work.
        (was.check == now.check && before > 0.0 && after < before * SMALLER_IMPACT_RATIO)
            .then(|| t!("model.verify.smaller", before = was.recorded_impact(), now = now.recorded_impact()))
    }

    fn missing_history(&self) -> String {
        let why = self
            .no_workload
            .map(|why| why.trim_end_matches('.').to_owned())
            .unwrap_or_else(|| t!("model.verify.no_statement_statistics"));
        t!("model.verify.no_query_history", why = why)
    }
}

pub struct ReportPair<'a, Facts> {
    pub before: Scan<'a, Facts>,
    pub after: Scan<'a, Facts>,
    pub identity: Comparison,
    pub measurement: Comparison,
}

fn concerns_queries<Facts>(finding: &Finding<Facts>) -> bool {
    !finding.queries.is_empty() || finding.subject.kind == SubjectKind::Query
}

impl<Facts: PortableFacts> ReportPair<'_, Facts> {
    /// An empty selection means all actionable findings in the earlier scan, in report order, then those that it left
    /// off a full list and that the later scan lists.
    pub fn verify(&self, ids: &[String], absence_problem: impl Fn(&Finding<Facts>) -> Option<String>) -> Verification {
        let word = || self.word(ids, &absence_problem);
        let mut outcome = word();
        let (recorded, recording) = i18n::record(word);
        outcome.keep_recipes(recorded, &recording);
        outcome
    }

    fn word(&self, ids: &[String], absence_problem: &impl Fn(&Finding<Facts>) -> Option<String>) -> Verification {
        let before = self.before.by_id();
        let after = self.after.by_id();
        let targets: Vec<_> = if ids.is_empty() {
            let listed = self.before.findings.iter().filter(|f| f.is_actionable());
            let climbed = self.after.findings.iter().filter(|f| {
                f.is_actionable() && !before.contains_key(f.id.as_str()) && self.before.coverage.is_unlisted(&f.id)
            });
            listed.chain(climbed).map(|f| f.id.as_str()).collect()
        } else {
            ids.iter().map(String::as_str).collect()
        };
        let findings: Vec<_> = targets
            .iter()
            .map(|&id| {
                let (prior, current) = (before.get(id), after.get(id));
                if matches!(prior, Some(None)) || matches!(current, Some(None)) {
                    return outcome(
                        id,
                        None::<&Finding<Facts>>,
                        None,
                        VerifyStatus::Unknown,
                        Some(t!("model.absence.evidence_incomplete")),
                    );
                }
                let (was, now) = (prior.copied().flatten(), current.copied().flatten());
                let now = now.or_else(|| self.after.about_the_same_work(was?));
                let was = was.or_else(|| self.before.about_the_same_work(now?));
                let (status, note) = self.status(id, was, now, absence_problem);
                outcome(id, was, now, status, note)
            })
            .collect();

        let selected: BTreeSet<_> = targets.into_iter().collect();
        let new_findings: Vec<_> = self
            .after
            .findings
            .iter()
            .copied()
            .filter(|f| {
                self.identity.allows_comparison()
                    && (self.measurement.allows_comparison() || !concerns_queries(f))
                    && f.is_actionable()
                    && after[f.id.as_str()].is_some()
                    && !before.contains_key(f.id.as_str())
                    && self.before.about_the_same_work(f).is_none()
                    && !self.before.coverage.is_unlisted(&f.id)
                    && !selected.contains(f.id.as_str())
            })
            .map(|f| outcome(f.id.as_str(), None, Some(f), VerifyStatus::New, None))
            .collect();
        Verification {
            before_report_id: self.before.report_id(),
            after_report_id: self.after.report_id(),
            connection: self.after.connection.to_owned(),
            before_taken_at: self.before.taken_at.to_owned(),
            after_taken_at: self.after.taken_at.to_owned(),
            summary: summary(&findings, new_findings.len()),
            findings,
            new_findings,
        }
    }

    fn status(
        &self,
        id: &str,
        was: Option<&Finding<Facts>>,
        now: Option<&Finding<Facts>>,
        absence_problem: impl FnOnce(&Finding<Facts>) -> Option<String>,
    ) -> (VerifyStatus, Option<String>) {
        if let Some(reason) = self.identity.reason() {
            return (VerifyStatus::Unknown, Some(reason.explanation()));
        }
        if (was.is_some_and(concerns_queries) || now.is_some_and(concerns_queries))
            && self.before.history.is_some()
            && self.after.history.is_some()
            && let Some(reason) = self.measurement.reason()
        {
            return (VerifyStatus::Unknown, Some(reason.explanation()));
        }
        match (was, now) {
            (Some(was), Some(now)) => (VerifyStatus::StillPresent, self.after.still_present_note(was, now)),
            (_, None) if self.after.coverage.is_unlisted(id) => {
                (VerifyStatus::StillPresent, Some(t!("model.absence.unlisted")))
            }
            (Some(was), None) => self.absent(was, absence_problem),
            (None, Some(_)) if self.before.coverage.is_unlisted(id) => {
                (VerifyStatus::StillPresent, Some(t!("model.verify.listed_again")))
            }
            (None, Some(_)) => (VerifyStatus::StillPresent, Some(t!("model.verify.newly_reported"))),
            (None, None) => (VerifyStatus::Unknown, Some(t!("model.verify.unreported"))),
        }
    }

    fn absent(
        &self,
        was: &Finding<Facts>,
        absence_problem: impl FnOnce(&Finding<Facts>) -> Option<String>,
    ) -> (VerifyStatus, Option<String>) {
        if concerns_queries(was) && self.before.history.is_some() && self.after.history.is_none() {
            return (VerifyStatus::Unknown, Some(self.after.missing_history()));
        }
        if was.verification_basis == VerificationBasis::CounterChange {
            return (VerifyStatus::Unknown, Some(t!("model.verify.cumulative_counters")));
        }
        if let Some(missing) = absence_problem(was) {
            let note = [t!("model.verify.cannot_establish_fixed"), missing].join(" ");
            return (VerifyStatus::Unknown, Some(note));
        }
        (VerifyStatus::Fixed, None)
    }
}

fn outcome<Facts: RecordedFindingMessages>(
    id: &str,
    was: Option<&Finding<Facts>>,
    now: Option<&Finding<Facts>>,
    status: VerifyStatus,
    note: Option<String>,
) -> VerifiedFinding {
    VerifiedFinding {
        id: id.to_owned(),
        title: words(now.or(was).map_or_else(|| id.to_owned(), |f| f.recorded_title().to_string())),
        status,
        before: was.map(|f| words(f.recorded_impact().to_string())),
        after: now.map(|f| words(f.recorded_impact().to_string())),
        note: note.map(words),
    }
}

/// The words of one outcome. [`ReportPair::verify`] adds their recipes.
fn words(text: String) -> ReportText {
    ReportText::display_only(text)
}

#[cfg(test)]
mod tests;
