//! Which analysis of a revision its reader sees, when several versions of the rules analyzed it. The friendly views of
//! both warehouses choose their rows in the same order. The tests of all three share their cases.
use super::{ArchiveDomain, Assembly, invalid};
use chrono::SecondsFormat;
use culprit_evidence::{analytical::ranked_answers::AnalysisRank, reader_contract::archive::ArchivedIncident};
use culprit_model::Result;
use culprit_protocol::{IncidentInterpretation, OtherInterpretation};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug)]
struct Analysis<'a> {
    rank: AnalysisRank<'a>,
    rules_version: &'a str,
}

/// The analysis and the revision that an incident belongs to.
type Key = (String, String);

struct Choice {
    interpretations: Vec<IncidentInterpretation>,
    hidden: BTreeSet<Key>,
}

/// Chooses one analysis for each revision. A newer revision is never given up for an older one that the current rules
/// analyzed.
fn choose<I>(
    incidents: &BTreeMap<Key, I>,
    analyses: &BTreeMap<&str, Analysis<'_>>,
    same_result: impl Fn(&I, &I) -> bool,
) -> Result<Choice> {
    let mut revisions = BTreeMap::<&str, Vec<(Analysis<'_>, &I)>>::new();
    for ((analysis, revision), incident) in incidents {
        let analysis = *analyses.get(analysis.as_str()).ok_or_else(invalid)?;
        revisions.entry(revision).or_default().push((analysis, incident));
    }
    let mut choice = Choice { interpretations: vec![], hidden: BTreeSet::new() };
    for (revision, mut ranked) in revisions {
        ranked.sort_by_key(|(analysis, _)| std::cmp::Reverse(analysis.rank));
        let ((shown, result), others) = ranked.split_first().ok_or_else(invalid)?;
        choice.hidden.extend(others.iter().map(|(other, _)| (other.rank.id.to_owned(), revision.to_owned())));
        let others = others.iter().map(|(other, incident)| OtherInterpretation {
            analysis_id: other.rank.id.into(),
            rules_version: other.rules_version.into(),
            recorded_at: other.rank.recorded_at.to_rfc3339_opts(SecondsFormat::AutoSi, true),
            same_result: same_result(incident, result),
        });
        let mut interpretation = IncidentInterpretation {
            analysis_id: shown.rank.id.into(),
            revision_id: revision.into(),
            rules_version: shown.rules_version.into(),
            by_current_rules: shown.rank.by_current_rules,
            others: others.collect(),
            explanation: String::new(),
        };
        if let Some(explanation) = interpretation.explain() {
            interpretation.explanation = explanation;
            choice.interpretations.push(interpretation);
        }
    }
    Ok(choice)
}

impl<D: ArchiveDomain> Assembly<'_, D> {
    /// Keeps one analysis of each revision. The incidents must be ready for the reader already.
    pub(super) fn choose_analyses(&mut self) -> Result<()> {
        self.session.check()?;
        let rules = D::current_rules();
        let mut analyses = BTreeMap::<&str, Analysis<'_>>::new();
        for context in self.analyses.values() {
            let description = &context.description;
            let rank = AnalysisRank::of(description, rules.made(description))?;
            // An analysis that was delivered twice counts from its last delivery, as in the views.
            let analysis = Analysis { rank, rules_version: &description.rules_version };
            let latest = analyses.entry(rank.id).or_insert(analysis);
            latest.rank = latest.rank.max(rank);
        }
        let Choice { interpretations, hidden } = choose(&self.incidents, &analyses, D::Incident::same_result)?;
        self.incidents.retain(|key, _| !hidden.contains(key));
        // What an analysis lacked doesn't matter to a reader who sees nothing of it.
        let shown = self.incidents.values().map(D::Incident::analysis_id).collect::<BTreeSet<_>>();
        let hidden = hidden.iter().map(|(analysis, _)| analysis.as_str()).collect::<BTreeSet<_>>();
        self.analyses.retain(|_, context| {
            let id = context.description.analysis_id.as_str();
            shown.contains(id) || !hidden.contains(id)
        });
        self.interpretations = interpretations;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
