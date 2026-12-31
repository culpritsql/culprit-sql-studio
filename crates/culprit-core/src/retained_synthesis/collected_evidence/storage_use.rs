//! Who used a storage that was slow. A capture of the files names no statement, so the query history beside it is asked,
//! and only if the files were slow.
use super::{Result, invalid};
use crate::{
    Finding,
    evidence::{NativeProjection, NativeRange},
};
use culprit_check_kit::statements_beside::{StatementBeside, StatementsBeside};
use culprit_checks::case::StorageUser;
use culprit_evidence::original_projection::{
    finding::FindingEvidence,
    window::{
        PreparedPopulation,
        history::index::{HistoryInput, QueryHistory},
    },
};
use culprit_model::{
    Engine, UtcInstant,
    derived_diagnosis::{CollectedQueryInput, CollectedQueryPopulation},
    finding::{QueryRef, StatementStorage},
    locate_error,
    workload::{family::RecordedQuery, share::WorkMeasure},
};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    derived_diagnosis::{DefinedQuery, participants::DerivedWhen},
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap, HashSet},
};

/// The history of the server whose files were slow.
pub(super) struct StorageHistory<'a> {
    index: QueryHistory<'a, NativeRange>,
    population: CollectedQueryPopulation,
    inputs: Vec<CollectedQueryInput>,
    pub statements: StatementsBeside,
}

impl<'a> StorageHistory<'a> {
    /// `None` if the history has no statement of an application, or if it has those of several servers. Then nobody can
    /// tell which of them used these files.
    pub fn read(
        original: &'a NativeProjection<'a>,
        owner: Engine,
        server_started_at: Option<UtcInstant>,
    ) -> Result<Option<Self>> {
        let input = HistoryInput::<NativeRange>::require(original)?;
        let Some(history) = original.source().query_history() else { return Err(locate_error!(invalid())) };
        let index = input.index(None)?;
        let recorded = RefCell::new(HashMap::new());
        let (population, inputs, workload) = {
            // Nobody looks at the plans here, and the statements aren't ranked again. Only what each one needed counts.
            let mut populations = index.prepare(
                owner,
                |_| Ok(None),
                |interval| {
                    let of = |query: RecordedQuery<'_>| {
                        let [pages, log] =
                            [WorkMeasure::PhysicalReads, WorkMeasure::LogBytes].map(|of| query.work.amount(of));
                        (query.query.clone(), (pages, log))
                    };
                    recorded.borrow_mut().extend(interval.queries.into_iter().map(of));
                    None
                },
            )?;
            let (Some(only), None) = (populations.next(), populations.next()) else { return Ok(None) };
            let PreparedPopulation { population, query_inputs, workload, .. } = only?;
            (population, query_inputs, workload)
        };
        let Some(workload) = workload else { return Ok(None) };
        let recorded = recorded.into_inner();
        // A history has an entry for each plan of a statement and for each way in which its runs ended. The numbers are those
        // of the whole statement, so it counts once, under the entry that ran longest.
        let mut entries: Vec<_> = workload.queries.iter().collect();
        entries.sort_by(|one, other| {
            other.total_time_ms.total_cmp(&one.total_time_ms).then_with(|| one.id.cmp(&other.id))
        });
        let mut listed = HashSet::new();
        entries.retain(|query| listed.insert(query.native_identity.as_ref()));
        let statements = entries.into_iter().map(|query| {
            let needed = query.native_identity.as_ref().and_then(|identity| recorded.get(identity));
            let (physical_reads, log_bytes) = needed.copied().unwrap_or_default();
            StatementBeside { query: query.id.clone(), physical_reads, log_bytes }
        });
        let statements = StatementsBeside {
            source: workload.source_name(),
            interval: history.interval.clone(),
            server_started_at,
            statements: statements.collect(),
        };
        Ok(Some(Self { index, population, inputs, statements }))
    }

    /// The text and the row of each statement that these findings name.
    pub fn users(&self, findings: &[Finding]) -> Result<StorageUsers> {
        let interval = &self.statements.interval;
        let when = DerivedWhen::measured(&interval.from, &interval.until).ok_or_else(|| locate_error!(invalid()))?;
        let mut statements = BTreeMap::new();
        for named in findings.iter().flat_map(|finding| &finding.facts.base.used_storage) {
            let query = QueryRef { id: named.query.clone(), plan_node: None, note: None };
            let found = self.index.finding(&self.population, &self.inputs, &[query], None)?;
            let FindingEvidence { text: Some(text), measured: Some(measured), .. } = found else {
                return Err(locate_error!(invalid()));
            };
            statements.insert(named.query.clone(), (text, measured));
        }
        Ok(StorageUsers { when, statements })
    }
}

/// The statements that the findings of one analysis name for a slow storage, as the history has them.
pub(crate) struct StorageUsers {
    when: DerivedWhen,
    statements: BTreeMap<String, (DefinedQuery, DiagnosticEvidenceRef)>,
}

impl StorageUsers {
    pub fn of(&self, named: &[StatementStorage]) -> Result<Vec<StorageUser>> {
        let user = |one: &StatementStorage| {
            let (text, measured) = self.statements.get(&one.query).cloned().ok_or_else(|| locate_error!(invalid()))?;
            Ok(StorageUser { text, measured, used: one.used, when: self.when.clone() })
        };
        named.iter().map(user).collect()
    }
}

#[cfg(test)]
mod tests;
