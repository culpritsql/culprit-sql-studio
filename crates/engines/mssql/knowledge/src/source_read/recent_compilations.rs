//! The queries that needed the most memory to compile in the hour before a compile wait was explained. Query Store
//! records a compilation when it has ended, so it can't show who held the compile memory at that moment.
use crate::{
    query_store::{
        compilation::{MssqlQueryCompilation, baseline::CompilationCounterPoint},
        reads::costs::HEAVIEST_COMPILATIONS,
    },
    read_sources::query_store::QUERY_COMPILATION,
};
use culprit_model::{Result, SourceState, locate_error, resources::CompilationMemory};
use culprit_protocol::{
    CollectionStop, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity,
    NativeSourceReadScope, source_read::SnapshotReceipts,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod report;

/// How many queries an incident names.
const MAX_HEAVIEST: usize = 3;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct RecentCompilation {
    pub observation: DiagnosticEvidenceRef,
    pub counters: CompilationCounterPoint,
    #[serde(deserialize_with = "Option::deserialize")]
    pub memory: Option<CompilationMemory>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct RecentCompilationsAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: SourceState,
    /// The queries that the read returned. When the read is partial, there can be more.
    pub queries: u32,
    /// Those of them whose last compilation took the most memory.
    pub heaviest: Vec<RecentCompilation>,
}

impl RecentCompilationsAnswer {
    pub fn from_compilations<'a>(
        read: SnapshotReceipts,
        rows: impl IntoIterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a MssqlQueryCompilation)>>,
    ) -> Result<Self> {
        let recent = Recent::among(&read.result, rows)?;
        let answer = Self {
            basis: read.basis,
            basis_context: read.basis_context,
            result: read.result,
            result_context: read.result_context,
            source_state: read.source_state,
            queries: recent.queries,
            heaviest: recent.heaviest,
        };
        answer.is_valid().then_some(answer).ok_or_else(invalid)
    }

    pub fn is_valid(&self) -> bool {
        self.result.follows_native_read(crate::ID, &self.basis, &self.basis_context, &self.result_context)
            && NativeSourceReadScope::from_context(&self.result_context)
                .is_ok_and(|scope| scope.matches_context(&self.basis_context))
            && self.queries as usize <= HEAVIEST_COMPILATIONS
            && self.heaviest.len() == MAX_HEAVIEST.min(self.queries as usize)
            && (self.queries == 0 || matches!(self.source_state, SourceState::Collected | SourceState::Partial))
            && self.heaviest.windows(2).all(|pair| last_memory(&pair[0]) >= last_memory(&pair[1]))
            && self.heaviest.iter().all(|query| {
                matches_receipt(&query.observation, &self.result, &query.counters)
                    && query.memory.as_ref().is_none_or(|memory| memory.is_valid() && memory.is_measured())
            })
    }

    /// Every query that can still be read has to agree with the saved ones.
    pub fn verify_selection<'a>(
        &self,
        read_complete: bool,
        rows: impl IntoIterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a MssqlQueryCompilation)>>,
    ) -> Result<()> {
        let found = Recent::among(&self.result, rows)?;
        let agrees = if read_complete {
            (found.queries, &found.heaviest) == (self.queries, &self.heaviest)
        } else {
            found.queries <= self.queries
                && found
                    .heaviest
                    .iter()
                    .zip(&self.heaviest)
                    .all(|(found, saved)| last_memory(found) <= last_memory(saved))
        };
        agrees.then_some(()).ok_or_else(invalid)
    }

    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.basis).chain(self.result_rows())
    }

    /// The rows that the words quote.
    pub fn result_rows(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.heaviest.iter().map(|query| &query.observation)
    }
}

struct Recent {
    queries: u32,
    heaviest: Vec<RecentCompilation>,
}

impl Recent {
    fn among<'a>(
        result: &DiagnosticCaptureRef,
        rows: impl IntoIterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a MssqlQueryCompilation)>>,
    ) -> Result<Self> {
        let mut queries = 0;
        let mut heaviest = Vec::new();
        for row in rows {
            let (observation, native) = row?;
            let counters = CompilationCounterPoint::from_compilation(&native.key()?, native);
            if !matches_receipt(observation, result, &counters) {
                return Err(invalid());
            }
            queries += 1;
            heaviest.push(RecentCompilation {
                observation: observation.clone(),
                counters,
                memory: native.memory.clone(),
            });
        }
        // The sort keeps the order of the read among queries that took as much.
        heaviest.sort_by(|left, right| last_memory(right).total_cmp(&last_memory(left)));
        heaviest.truncate(MAX_HEAVIEST);
        Ok(Self { queries, heaviest })
    }
}

/// The last compilation is the one of the last hour. An unknown size sorts behind every known one.
fn last_memory(query: &RecentCompilation) -> f64 {
    query.memory.as_ref().and_then(|memory| memory.last_kb).unwrap_or(-1.0)
}

fn matches_receipt(
    observation: &DiagnosticEvidenceRef,
    result: &DiagnosticCaptureRef,
    counters: &CompilationCounterPoint,
) -> bool {
    observation.belongs_to(result)
        && counters.is_valid()
        && matches!(&observation.native_key, NativeRecordIdentity::Operational { source, key }
            if source == QUERY_COMPILATION.id && key == &counters.observation_key)
}

fn invalid() -> culprit_model::Error {
    locate_error!(CollectionStop::InvalidPage.error())
}

#[cfg(test)]
mod tests;
