//! Which of several analyses counts. After an update the new rules analyze again what the collector still has, so the
//! archive can hold several analyses of one read.
use super::{Basis, Reading, newest};
use culprit_model::{ComponentVersion, Result, error_detail::DeliveryProblem, parse_utc_instant};
use culprit_protocol::derived_diagnosis::{DerivedDiagnosisDescription, JUDGED_INPUT};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

/// The analyses of one read have the same value in each of these columns of their publications.
pub const JUDGED_READ: &str = "ResourceId,JudgedSourceId,JudgedReadUntil";

/// Which one counts: the one by the current rules, and otherwise the newest. The warehouse's reader chooses in the same
/// order, which is that of [`AnalysisRank`].
pub const SHOWN_FIRST: &str = "ConfiguredRules desc,RecordedAt desc,AnalysisId desc";

/// The rules of one build. A reader's own count first.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct AnalysisRules {
    pub analyzer: ComponentVersion,
    pub version: String,
}

impl AnalysisRules {
    /// Whether these rules made the analysis.
    pub fn made(&self, description: &DerivedDiagnosisDescription) -> bool {
        (&self.version, &self.analyzer) == (&description.rules_version, &description.analyzer)
    }
}

/// The greatest one is shown. Two of the same moment need an order too.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AnalysisRank<'a> {
    pub by_current_rules: bool,
    pub recorded_at: chrono::DateTime<chrono::Utc>,
    pub id: &'a str,
}

impl<'a> AnalysisRank<'a> {
    pub fn of(description: &'a DerivedDiagnosisDescription, by_current_rules: bool) -> Result<Self> {
        let recorded_at =
            parse_utc_instant(&description.recorded_at).map_err(|_| DeliveryProblem::Integrity.error())?;
        Ok(Self { by_current_rules, recorded_at, id: &description.analysis_id })
    }
}

/// [`JUDGED_READ`] within one resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct JudgedRead<'a> {
    pub source: &'a str,
    pub until: &'a str,
}

/// What an analysis says besides its answers.
#[derive(Clone, Debug)]
pub struct JudgedAnalysis<'a> {
    pub rank: AnalysisRank<'a>,
    pub read: JudgedRead<'a>,
    /// What they don't list wasn't there. Any other check doesn't say so.
    pub conclusive_checks: BTreeSet<String>,
}

impl<'a> JudgedAnalysis<'a> {
    pub fn of(description: &'a DerivedDiagnosisDescription, by_current_rules: bool) -> Result<Self> {
        let judged = description.inputs.get(usize::from(JUDGED_INPUT));
        let judged = judged.ok_or_else(|| DeliveryProblem::Integrity.error())?;
        Ok(Self {
            rank: AnalysisRank::of(description, by_current_rules)?,
            read: JudgedRead { source: &judged.capture.source_scope_id, until: &description.judged_read_until },
            conclusive_checks: description.finding_evaluations.conclusive_checks(description.left_out.as_ref()),
        })
    }
}

/// What still counts of each analysis.
///
/// A finding doesn't count any more if an analysis of the same read that comes before it judged the same check. That one
/// found it again, or it isn't there. One that couldn't judge the check says nothing about it, so the older finding stays.
///
/// An incident has no such rule. Every analysis has all incidents of its read, except those without room.
pub(super) struct Standing<'a>(BTreeMap<&'a str, Place<'a>>);

struct Place<'a> {
    rank: AnalysisRank<'a>,
    read: JudgedRead<'a>,
    /// The checks that an analysis before it judged.
    overruled: BTreeSet<String>,
}

impl<'a> Standing<'a> {
    /// Also those that found nothing belong here. They are what makes an older finding go away.
    pub(super) fn of(analyses: impl IntoIterator<Item = JudgedAnalysis<'a>>) -> Self {
        let mut analyses: Vec<_> = analyses.into_iter().collect();
        analyses.sort_by(|one, other| other.rank.cmp(&one.rank));
        let mut judged = BTreeMap::<JudgedRead<'_>, BTreeSet<String>>::new();
        let mut standing = BTreeMap::new();
        for JudgedAnalysis { rank, read, conclusive_checks } in analyses {
            let judged = judged.entry(read).or_default();
            // One that was delivered twice counts from its last delivery, and doesn't overrule itself.
            standing.entry(rank.id).or_insert_with(|| Place { rank, read, overruled: judged.clone() });
            judged.extend(conclusive_checks);
        }
        Self(standing)
    }

    /// The readings that count, each with its read. If several analyses of one read found the same, the first one's answer
    /// counts.
    pub(super) fn counting(
        &self,
        readings: impl IntoIterator<Item = Reading>,
    ) -> Result<Vec<(JudgedRead<'a>, Reading)>> {
        let mut counting = Vec::new();
        let mut found = BTreeMap::<_, (AnalysisRank<'_>, Reading)>::new();
        for next in readings {
            let place =
                self.0.get(next.answer.analysis_id.as_str()).ok_or_else(|| DeliveryProblem::Integrity.error())?;
            match &next.basis {
                Basis::Revision(_) => counting.push((place.read, next)),
                Basis::Check(check) if place.overruled.contains(check) => {}
                Basis::Check(_) => match found.entry((place.read, next.answer.case_id.clone())) {
                    Entry::Vacant(slot) => {
                        slot.insert((place.rank, next));
                    }
                    Entry::Occupied(mut slot) => {
                        let (rank, known) = slot.get();
                        if place.rank.cmp(rank).then_with(|| newest(&next, known)).is_gt() {
                            slot.insert((place.rank, next));
                        }
                    }
                },
            }
        }
        counting.extend(found.into_iter().map(|((read, _), (_, reading))| (read, reading)));
        Ok(counting)
    }
}

#[cfg(test)]
mod tests;
