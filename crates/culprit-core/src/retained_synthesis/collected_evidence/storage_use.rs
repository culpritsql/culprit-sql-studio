//! Who used a storage that was slow. A capture of the files names no statement, so what was recorded of the statements
//! beside it is asked, and only if the files were slow.
use super::{
    Result, invalid,
    own::{Beside, server_of},
};
use crate::{
    Finding,
    engines::{SavedCounters, statement_report},
    evidence::{NativeProjection, NativeRange},
    telemetry::{CollectionDescription, SnapshotDataset},
};
use culprit_check_kit::statements_beside::{StatementBeside, StatementsBeside};
use culprit_checks::case::StorageUser;
use culprit_evidence::original_projection::{
    finding::{FindingEvidence, StatementEvidence},
    window::{
        PreparedPopulation,
        history::index::{HistoryInput, QueryHistory},
    },
};
use culprit_model::{
    Engine, NativeQueryIdentity, UtcInstant,
    derived_diagnosis::{CollectedQueryInput, CollectedQueryPopulation},
    finding::{QueryRef, StatementStorage},
    locate_error,
    workload::{
        family::{RecordedInterval, RecordedQuery},
        share::{RecognizedStatements, WorkMeasure},
    },
};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    derived_diagnosis::{DefinedQuery, participants::DerivedWhen},
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap, HashSet},
};

/// What was recorded of the statements that ran on the server whose files were slow, in a time before the files were read.
pub(super) struct RecordedUse<'a> {
    source: Source<'a>,
    pub statements: StatementsBeside,
}

enum Source<'a> {
    History(Box<History<'a>>),
    /// Of each database that somebody reads on this server.
    Counters(Vec<StatementEvidence>),
}

struct History<'a> {
    index: QueryHistory<'a, NativeRange>,
    population: CollectedQueryPopulation,
    inputs: Vec<CollectedQueryInput>,
}

/// What each statement of one time needed of the storage. The numbers are taken from what the source recorded, because a
/// report of the statements doesn't have all of them. Nobody looks at the plans here, and the statements aren't ranked again.
#[derive(Default)]
struct Needed(RefCell<HashMap<NativeQueryIdentity, [Option<f64>; 2]>>);

impl Needed {
    fn note(&self, interval: RecordedInterval<'_>) -> Option<RecognizedStatements> {
        let of = |query: RecordedQuery<'_>| {
            let needed = [WorkMeasure::PhysicalReads, WorkMeasure::LogBytes].map(|of| query.work.amount(of));
            (query.query.clone(), needed)
        };
        self.0.borrow_mut().extend(interval.queries.into_iter().map(of));
        None
    }

    fn of(&self, id: &str, query: Option<&NativeQueryIdentity>) -> StatementBeside {
        let needed = query.and_then(|query| self.0.borrow().get(query).copied());
        let [physical_reads, log_bytes] = needed.unwrap_or_default();
        StatementBeside { query: id.into(), physical_reads, log_bytes }
    }
}

impl<'a> RecordedUse<'a> {
    /// `None` if nobody recorded a statement of an application.
    pub fn read(files: &NativeProjection<'_>, beside: Beside<'a>, owner: Engine) -> Result<Option<Self>> {
        let header = files.source().observation.snapshot();
        let started_at = header.and_then(|header| header.server_started_at()).cloned();
        match beside.history_before {
            Some(history) => Self::of_history(history, owner, started_at),
            None => Self::of_counters(files, beside.originals, owner, started_at),
        }
    }

    /// `None` too if the history has the statements of several servers. Then nobody can tell which of them used these files.
    fn of_history(
        original: &'a NativeProjection<'a>,
        owner: Engine,
        server_started_at: Option<UtcInstant>,
    ) -> Result<Option<Self>> {
        let input = HistoryInput::<NativeRange>::require(original)?;
        let Some(history) = original.source().query_history() else { return Err(locate_error!(invalid())) };
        let index = input.index(None)?;
        let needed = Needed::default();
        let (population, inputs, workload) = {
            let mut populations = index.prepare(owner, |_| Ok(None), |interval| needed.note(interval))?;
            let (Some(only), None) = (populations.next(), populations.next()) else { return Ok(None) };
            let PreparedPopulation { population, query_inputs, workload, .. } = only?;
            (population, query_inputs, workload)
        };
        let Some(workload) = workload else { return Ok(None) };
        // A history has an entry for each plan of a statement and for each way in which its runs ended. The numbers are those
        // of the whole statement, so it counts once, under the entry that ran longest.
        let mut entries: Vec<_> = workload.queries.iter().collect();
        entries.sort_by(|one, other| {
            other.total_time_ms.total_cmp(&one.total_time_ms).then_with(|| one.id.cmp(&other.id))
        });
        let mut listed = HashSet::new();
        entries.retain(|query| listed.insert(query.native_identity.as_ref()));
        let statements = entries.into_iter().map(|query| needed.of(&query.id, query.native_identity.as_ref()));
        let statements = StatementsBeside {
            source: workload.source_name(),
            from: UtcInstant::parse(&history.interval.from)?,
            until: UtcInstant::parse(&history.interval.until)?,
            server_started_at,
            statements: statements.collect(),
        };
        let source = Source::History(Box::new(History { index, population, inputs }));
        Ok(Some(Self { source, statements }))
    }

    /// A server counts the statements of all its databases, and each database has its own capture of them. The files belong
    /// to the server, so what all of them needed counts together.
    fn of_counters(
        files: &NativeProjection<'_>,
        originals: &[&'a NativeProjection<'a>],
        owner: Engine,
        server_started_at: Option<UtcInstant>,
    ) -> Result<Option<Self>> {
        let Some(report) = statement_report(&owner.id()) else { return Ok(None) };
        let mut together: Option<StatementsBeside> = None;
        let mut evidence = Vec::new();
        for counters in newest_counters(files, originals)? {
            let counters = SavedCounters::open::<NativeRange>(counters)?;
            let needed = Needed::default();
            let projected = report.project_retained(&counters, originals, &|interval| needed.note(interval))?;
            let Some((workload, texts)) = projected.and_then(|found| Some((found.workload?, found.query_evidence)))
            else {
                continue;
            };
            // Without an interval of its own, nobody knows when its statements ran.
            let (Some(from), Some(until)) = (&workload.window_start, &workload.window_end) else { continue };
            let (from, until) = (UtcInstant::parse(from)?, UtcInstant::parse(until)?);
            let together = together.get_or_insert_with(|| StatementsBeside {
                source: workload.source_name(),
                from: from.clone(),
                until: until.clone(),
                server_started_at: server_started_at.clone(),
                statements: Vec::new(),
            });
            together.from = from.min(together.from.clone());
            together.until = until.max(together.until.clone());
            let own = workload.queries.iter();
            together.statements.extend(own.map(|query| needed.of(&query.id, query.native_identity.as_ref())));
            evidence.push(texts);
        }
        Ok(together.map(|statements| Self { source: Source::Counters(evidence), statements }))
    }

    /// The text and the row of each statement that these findings name.
    pub fn users(&self, findings: &[Finding]) -> Result<StorageUsers> {
        let StatementsBeside { from, until, .. } = &self.statements;
        let when = DerivedWhen::measured(from.as_str(), until.as_str()).ok_or_else(|| locate_error!(invalid()))?;
        let mut statements = BTreeMap::new();
        for named in findings.iter().flat_map(|finding| &finding.facts.base.used_storage) {
            let query = [QueryRef { id: named.query.clone(), plan_node: None, note: None }];
            let shown = |found: FindingEvidence| found.text.zip(found.measured);
            let found = match &self.source {
                Source::History(history) => {
                    shown(history.index.finding(&history.population, &history.inputs, &query, None)?)
                }
                // Only one database has a statement of this ID.
                Source::Counters(databases) => {
                    databases.iter().find_map(|texts| texts.finding(&query, None).map(shown).transpose()).transpose()?
                }
            };
            let Some((text, measured)) = found else { return Err(locate_error!(invalid())) };
            statements.insert(named.query.clone(), (text, measured));
        }
        Ok(StorageUsers { when, statements })
    }
}

/// Whether these are numbers of statements that the server had already counted when it was asked for these files. What they
/// count is in the counters of the files too, if those go back far enough.
pub fn counted_before(statements: &CollectionDescription, files: &CollectionDescription) -> Result<bool> {
    let (Some(counted), Some(read)) = (statements.observation.snapshot(), files.observation.snapshot()) else {
        return Ok(false);
    };
    let server = server_of(files)?;
    Ok(counted.dataset == SnapshotDataset::StatementCounters
        && server.is_some()
        && server == server_of(statements)?
        && UtcInstant::parse(&counted.observed_until)? <= UtcInstant::parse(&read.observed_from)?)
}

/// The newest ones of each database on the server of these files.
fn newest_counters<'a>(
    files: &NativeProjection<'_>,
    originals: &[&'a NativeProjection<'a>],
) -> Result<Vec<&'a NativeProjection<'a>>> {
    let mut newest = BTreeMap::new();
    for &counters in originals {
        if !counted_before(counters.source(), files.source())? {
            continue;
        }
        let until = UtcInstant::parse(counters.collected_until())?;
        let database = counters.source().target.telemetry_id()?;
        let of_its_database = newest.entry(database).or_insert((until.clone(), counters));
        if until > of_its_database.0 {
            *of_its_database = (until, counters);
        }
    }
    Ok(newest.into_values().map(|(_, counters)| counters).collect())
}

/// The statements that the findings of one analysis name for a slow storage, as their source has them.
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
