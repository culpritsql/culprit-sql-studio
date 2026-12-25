//! What a scan has for the answer about one of its findings. The same rules put that answer together as for a finding of
//! the collector. Only the rows come from one saved look at the server.
use culprit_model::{
    GrammarProfile, NativeIdentity, NativeQueryIdentity, QueryStat, Result, Setting, Workload,
    finding::{Finding, FindingFacts, SubjectKind},
    plan::DefinitionPayload,
};
use culprit_protocol::{
    DiagnosticEvidenceRef, Look, NativeRecordIdentity, capture_digest,
    derived_diagnosis::{DefinedQuery, participants::DerivedWhen},
};
use serde::Serialize;

/// Where a scan has the values of its settings.
const SETTINGS: &str = "settings";

pub struct ScanRows<'a, P, C, V, W> {
    pub look: &'a Look,
    pub taken_at: &'a str,
    pub workload: Option<&'a Workload<P, C, V, W>>,
    pub settings: &'a [Setting],
    pub grammar: &'a GrammarProfile,
}

/// The text of the statement that a finding is about, and the row that says most about it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ScanEvidence {
    pub text: Option<DefinedQuery>,
    pub measured: Option<DiagnosticEvidenceRef>,
}

impl<P: Serialize, C: Serialize, V: Serialize, W: Serialize> ScanRows<'_, P, C, V, W> {
    /// The time that the numbers of its statements cover. Running totals go on until the scan.
    pub fn looked_at(&self) -> DerivedWhen {
        let covered = self.workload.and_then(|workload| {
            let until = workload.window_end.as_deref().unwrap_or(self.taken_at);
            DerivedWhen::measured(workload.window_start.as_deref()?, until)
        });
        covered.unwrap_or(DerivedWhen::Unknown)
    }

    pub fn evidence<Facts>(&self, finding: &Finding<Facts>, facts: &FindingFacts) -> Result<ScanEvidence> {
        if finding.subject.kind == SubjectKind::Setting {
            return Ok(ScanEvidence { text: None, measured: self.setting(&finding.subject.name)? });
        }
        let Some((place, query)) = self.statement(finding, facts) else { return Ok(ScanEvidence::default()) };
        let measured = NativeRecordIdentity::Runtime(NativeIdentity::new(&query.id));
        Ok(ScanEvidence {
            text: Some(self.definition(place, query)?),
            measured: Some(self.look.row(measured, place, query)?),
        })
    }

    /// The query with most work, if the finding is about one statement. Queries of several statements are examples.
    fn statement<Facts>(
        &self,
        finding: &Finding<Facts>,
        facts: &FindingFacts,
    ) -> Option<(usize, &QueryStat<P, C, V, W>)> {
        let mut queries = self.workload?.queries.iter().enumerate();
        match (&facts.recorded_statement, finding.queries.as_slice()) {
            (Some(recorded), _) => {
                let same = queries.filter(|(_, query)| query.statement.as_ref() == Some(&recorded.statement.id));
                same.max_by(|(_, one), (_, other)| one.total_time_ms.total_cmp(&other.total_time_ms))
            }
            (None, [only]) => queries.find(|(_, query)| query.id == only.id),
            (None, _) => None,
        }
    }

    fn definition(&self, place: usize, query: &QueryStat<P, C, V, W>) -> Result<DefinedQuery> {
        let identity = query
            .native_identity
            .clone()
            .unwrap_or_else(|| NativeQueryIdentity { query_id: query.id.clone(), qualifiers: Default::default() });
        // A source with a history defines its queries in it. Running totals have the text beside the numbers.
        let has_history = self.workload.is_some_and(|workload| workload.windowed);
        let native_key = if has_history {
            NativeRecordIdentity::QueryDefinition(capture_digest(&identity)?)
        } else {
            NativeRecordIdentity::Runtime(NativeIdentity::new(&query.id))
        };
        Ok(DefinedQuery {
            reference: self.look.row(native_key, place, query)?,
            sql: DefinitionPayload::sql_with_grammar(&query.text, self.grammar),
            identity,
        })
    }

    /// `None` if several have the name: one of them may be another database's.
    fn setting(&self, name: &str) -> Result<Option<DiagnosticEvidenceRef>> {
        let mut named = self.settings.iter().enumerate().filter(|(_, setting)| setting.name == name);
        let (Some((place, setting)), None) = (named.next(), named.next()) else { return Ok(None) };
        let native_key = NativeRecordIdentity::Setting {
            source: SETTINGS.into(),
            namespace: setting.scope.clone(),
            name: setting.name.clone(),
        };
        self.look.row(native_key, place, setting).map(Some)
    }
}

#[cfg(test)]
mod tests;
