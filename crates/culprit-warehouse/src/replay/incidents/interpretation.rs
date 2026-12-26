//! Which analysis of a revision its reader sees, when several versions of the rules analyzed it. The friendly views of
//! both warehouses choose their rows in the same order. The tests of all three share their cases.
use super::{ArchiveDomain, Assembly, invalid};
use chrono::{DateTime, SecondsFormat, Utc};
use culprit_evidence::reader_contract::archive::ArchivedIncident;
use culprit_model::Result;
use culprit_protocol::{IncidentInterpretation, OtherInterpretation};
use std::collections::{BTreeMap, BTreeSet};

/// The greatest one is shown: by the current rules, otherwise the newest. Two of the same moment need an order too.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Analysis<'a> {
    by_current_rules: bool,
    recorded_at: DateTime<Utc>,
    id: &'a str,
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
        ranked.sort_by_key(|(analysis, _)| std::cmp::Reverse(*analysis));
        let ((shown, result), others) = ranked.split_first().ok_or_else(invalid)?;
        choice.hidden.extend(others.iter().map(|(other, _)| (other.id.to_owned(), revision.to_owned())));
        let others = others.iter().map(|(other, incident)| OtherInterpretation {
            analysis_id: other.id.into(),
            rules_version: other.rules_version.into(),
            recorded_at: other.recorded_at.to_rfc3339_opts(SecondsFormat::AutoSi, true),
            same_result: same_result(incident, result),
        });
        let mut interpretation = IncidentInterpretation {
            analysis_id: shown.id.into(),
            revision_id: revision.into(),
            rules_version: shown.rules_version.into(),
            by_current_rules: shown.by_current_rules,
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
        let mut analyses = BTreeMap::<&str, Analysis<'_>>::new();
        for context in self.analyses.values() {
            let description = &context.description;
            let analysis = Analysis {
                by_current_rules: D::by_current_rules(description),
                recorded_at: culprit_model::parse_utc_instant(&description.recorded_at).map_err(|_| invalid())?,
                id: &description.analysis_id,
                rules_version: &description.rules_version,
            };
            // An analysis that was delivered twice counts from its last delivery, as in the views.
            let latest = analyses.entry(analysis.id).or_insert(analysis);
            *latest = (*latest).max(analysis);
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
