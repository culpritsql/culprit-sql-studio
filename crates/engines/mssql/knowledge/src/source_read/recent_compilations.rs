//! What was compiled around a compile wait. Query Store records a compilation when it has ended, so it can't show who
//! held the compile memory at that moment. It shows which queries need much of it.
use crate::{
    query_store::compilation::{
        MssqlQueryCompilation,
        baseline::{CompilationCounterPoint, MAX_QUERY_COMPILATION_OBSERVATIONS},
    },
    read_sources::query_store::QUERY_COMPILATION,
};
use culprit_model::{Result, SourceState, UtcInstant, locate_error, resources::CompilationMemory};
use culprit_protocol::{
    CollectionStop, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity,
    NativeSourceReadScope, source_read::SnapshotReceipts,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod report;

/// A compilation counts as recent when it started at most this long before the read.
const RECENT_SECONDS: f64 = 3600.0;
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
    /// The queries in the answer, and how many of them were compiled in the hour before it.
    pub queries: u32,
    pub recent: u32,
    /// The recent ones whose last compilation took the most memory.
    pub heaviest: Vec<RecentCompilation>,
}

impl RecentCompilationsAnswer {
    pub fn from_compilations<'a>(
        read: SnapshotReceipts,
        rows: impl IntoIterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a MssqlQueryCompilation)>>,
    ) -> Result<Self> {
        let recent = Recent::among(&read.result, &read.result_context, rows)?;
        let answer = Self {
            basis: read.basis,
            basis_context: read.basis_context,
            result: read.result,
            result_context: read.result_context,
            source_state: read.source_state,
            queries: recent.queries,
            recent: recent.recent,
            heaviest: recent.heaviest,
        };
        answer.is_valid().then_some(answer).ok_or_else(invalid)
    }

    pub fn is_valid(&self) -> bool {
        self.result.follows_native_read(crate::ID, &self.basis, &self.basis_context, &self.result_context)
            && NativeSourceReadScope::from_context(&self.result_context)
                .is_ok_and(|scope| scope.matches_context(&self.basis_context))
            && self.queries as usize <= MAX_QUERY_COMPILATION_OBSERVATIONS
            && self.recent <= self.queries
            && self.heaviest.len() == MAX_HEAVIEST.min(self.recent as usize)
            && (self.queries == 0 || matches!(self.source_state, SourceState::Collected | SourceState::Partial))
            && self.heaviest.windows(2).all(|pair| last_memory(&pair[0]) >= last_memory(&pair[1]))
            && self.heaviest.iter().all(|query| {
                matches_receipt(&query.observation, &self.result, &query.counters)
                    && query.memory.as_ref().is_none_or(|memory| memory.is_valid() && memory.is_measured())
                    && is_recent(&query.counters, &self.result_context).unwrap_or(false)
            })
    }

    /// Every query that can still be read has to agree with the saved ones.
    pub fn verify_selection<'a>(
        &self,
        read_complete: bool,
        rows: impl IntoIterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a MssqlQueryCompilation)>>,
    ) -> Result<()> {
        let found = Recent::among(&self.result, &self.result_context, rows)?;
        let agrees = if read_complete {
            (found.queries, found.recent, &found.heaviest) == (self.queries, self.recent, &self.heaviest)
        } else {
            found.queries <= self.queries
                && found.recent <= self.recent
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
    recent: u32,
    heaviest: Vec<RecentCompilation>,
}

impl Recent {
    fn among<'a>(
        result: &DiagnosticCaptureRef,
        read: &NativeReadContext,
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
            if is_recent(&counters, read)? {
                heaviest.push(RecentCompilation {
                    observation: observation.clone(),
                    counters,
                    memory: native.memory.clone(),
                });
            }
        }
        let recent = heaviest.len() as u32;
        // The sort keeps the order of the read among queries that took as much.
        heaviest.sort_by(|left, right| last_memory(right).total_cmp(&last_memory(left)));
        heaviest.truncate(MAX_HEAVIEST);
        Ok(Self { queries, recent, heaviest })
    }
}

/// The last compilation is the one that ran in the recent time. An unknown size sorts behind every known one.
fn last_memory(query: &RecentCompilation) -> f64 {
    query.memory.as_ref().and_then(|memory| memory.last_kb).unwrap_or(-1.0)
}

/// Both times come from the server's clock.
fn is_recent(counters: &CompilationCounterPoint, read: &NativeReadContext) -> Result<bool> {
    let compiled = UtcInstant::parse(&counters.last_compile_at)?.epoch_seconds();
    let read = UtcInstant::parse(&read.observed_until)?.epoch_seconds();
    Ok((0.0..=RECENT_SECONDS).contains(&(read - compiled)))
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
