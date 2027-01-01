//! What a scan has for the answer about one of its findings. The same rules put that answer together as for a finding of
//! the collector. Only the rows come from one saved look at the server.
use super::{RowsOfFinding, StorageUser};
use culprit_model::{
    GrammarProfile, NativeIdentity, NativeQueryIdentity, Result,
    catalog::Setting,
    finding::{Finding, FindingFacts, SubjectKind},
    plan::DefinitionPayload,
    workload::{QueryStat, Workload},
};
use culprit_protocol::{
    DiagnosticEvidenceRef, Look, NativeRecordIdentity, capture_digest,
    derived_diagnosis::{DefinedQuery, participants::DerivedWhen},
};

/// Where a scan has the values of its settings.
const SETTINGS: &str = "settings";

pub struct ScanRows<'a, P, C, V, W> {
    pub look: &'a Look,
    pub taken_at: &'a str,
    pub workload: Option<&'a Workload<P, C, V, W>>,
    pub settings: &'a [Setting],
    pub grammar: &'a GrammarProfile,
}

impl<P, C, V, W> ScanRows<'_, P, C, V, W> {
    /// The time that the numbers of its statements cover. Running totals go on until the scan.
    pub fn looked_at(&self) -> DerivedWhen {
        let covered = self.workload.and_then(|workload| {
            let until = workload.window_end.as_deref().unwrap_or(self.taken_at);
            DerivedWhen::measured(workload.window_start.as_deref()?, until)
        });
        // Nobody may know since when a source has counted. What the row said when it was read is known.
        covered.unwrap_or_else(|| DerivedWhen::look(self.taken_at))
    }

    pub fn evidence<Facts>(&self, finding: &Finding<Facts>, facts: &FindingFacts) -> Result<RowsOfFinding> {
        if finding.subject.kind == SubjectKind::Setting {
            return Ok(RowsOfFinding::of_one(None, self.row_of_setting(&finding.subject.name)?));
        }
        // A source with a history defines its queries in it, and so does one that says which of them are one statement.
        // Running totals have the text beside the numbers.
        let is_defined = facts.recorded_statement.is_some() || self.workload.is_some_and(|workload| workload.windowed);
        let rows = |place, query| -> Result<_> {
            Ok((self.definition(place, query, is_defined)?, self.row_of_query(place, query)?))
        };
        let mut used_storage = Vec::new();
        for needed in &facts.used_storage {
            let Some((place, query)) = self.query(&needed.query) else { continue };
            let (text, measured) = rows(place, query)?;
            used_storage.push(StorageUser { text, measured, used: needed.used, when: self.looked_at() });
        }
        let of_one = self.statement(finding, facts).map(|(place, query)| rows(place, query)).transpose()?;
        let (text, measured) = of_one.unzip();
        Ok(RowsOfFinding { text, measured, used_storage })
    }

    fn row_of_query(&self, place: usize, query: &QueryStat<P, C, V, W>) -> Result<DiagnosticEvidenceRef> {
        self.look.row(NativeRecordIdentity::Runtime(NativeIdentity::new(&query.id)), place)
    }

    #[allow(clippy::type_complexity)] // As below.
    fn query(&self, id: &str) -> Option<(usize, &QueryStat<P, C, V, W>)> {
        self.workload?.queries.iter().enumerate().find(|(_, query)| query.id == id)
    }

    /// The query with most work, and its place in the workload, if the finding is about one statement. Queries of several
    /// statements are examples.
    #[allow(clippy::type_complexity)] // It's a query with its place. A name for that would hide more than it says.
    fn statement<Facts>(
        &self,
        finding: &Finding<Facts>,
        facts: &FindingFacts,
    ) -> Option<(usize, &QueryStat<P, C, V, W>)> {
        match (&facts.recorded_statement, finding.queries.as_slice()) {
            (Some(recorded), _) => {
                let queries = self.workload?.queries.iter().enumerate();
                let same = queries.filter(|(_, query)| query.statement.as_ref() == Some(&recorded.statement.id));
                same.max_by(|(_, one), (_, other)| one.total_time_ms.total_cmp(&other.total_time_ms))
            }
            (None, [only]) => self.query(&only.id),
            (None, _) => None,
        }
    }

    fn definition(&self, place: usize, query: &QueryStat<P, C, V, W>, is_defined: bool) -> Result<DefinedQuery> {
        let identity = query
            .native_identity
            .clone()
            .unwrap_or_else(|| NativeQueryIdentity { query_id: query.id.clone(), qualifiers: Default::default() });
        let native_key = if is_defined {
            NativeRecordIdentity::QueryDefinition(capture_digest(&identity)?)
        } else {
            NativeRecordIdentity::Runtime(NativeIdentity::new(&query.id))
        };
        Ok(DefinedQuery {
            reference: self.look.row(native_key, place)?,
            sql: DefinitionPayload::sql_with_grammar(&query.text, self.grammar),
            identity,
        })
    }

    /// `None` if several have the name: one of them may be another database's.
    fn row_of_setting(&self, name: &str) -> Result<Option<DiagnosticEvidenceRef>> {
        let mut named = self.settings.iter().enumerate().filter(|(_, setting)| setting.name == name);
        let (Some((place, setting)), None) = (named.next(), named.next()) else { return Ok(None) };
        let native_key = NativeRecordIdentity::Setting {
            source: SETTINGS.into(),
            namespace: setting.scope.clone(),
            name: setting.name.clone(),
        };
        self.look.row(native_key, place).map(Some)
    }
}

#[cfg(test)]
mod tests;
