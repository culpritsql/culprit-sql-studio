//! The checks that only one engine has.
//!
//! Core opens the scan, its catalog and its admitted plans. The engine decides from them and from the facts that it
//! recorded itself. Core goes through the engine's list and never asks for one certain check.

use crate::{
    Check, CheckDecl, ListedCheck, Scan, SharedCheck,
    counter_period::CounterWindow,
    engine_policy::AnalysisPolicies,
    index_findings::links::CatalogLinks,
    index_remedy::IndexCatalog,
    plan_warnings::{NativeWarnings, WarnedPlan},
    statement_handle::AppStatement,
};
use culprit_model::{
    DatabaseIdentity, PlanRelationName, ResolvedServer, Result, SectionProvenance, ServerInfo, SourceOutcome, SqlIdent,
    catalog::IndexStat,
    finding::Finding,
    i18n::CatalogKey,
    plan::PortablePlan,
    reports::{
        advice::IndexCandidate,
        digest::{DigestIndexCreate, DigestIndexDrop},
    },
    resources::SpaceUsage,
    workload::{LoggedFailure, Workload},
};
use std::{marker::PhantomData, sync::LazyLock};

/// What a scan lends an engine's own check. Nothing here is read or compared before a check asks for it.
pub trait OwnEvidence<'s, Own: OwnChecks> {
    fn scan(&self) -> &'s Scan<'s>;
    /// The scan that these facts belong to.
    fn origin(&self) -> SectionProvenance;
    fn server(&self) -> ResolvedServer<'s>;
    fn policies(&self) -> &'s AnalysisPolicies;
    fn facts(&self) -> OwnFacts<'s, Own>;
    /// What the engine itself measured about the statement in this position of the scan.
    fn measured(&self, statement: usize) -> Option<&'s Own::Measured>;
    /// What the engine itself keeps on the index in this position of the scan.
    fn on_index(&self, index: usize) -> Option<&'s Own::OnIndex>;
    /// The statements of the application. Statements that only watch the server aren't among them.
    fn app_statements(&self) -> Result<Vec<AppStatement<'s, Own::Planned>>>;
    /// How full the files of this database are, as any engine measures it.
    fn spaces(&self) -> Vec<&'s SpaceUsage>;
    /// The admitted plan of each statement, in the order of the scan's statements.
    fn plans(&self) -> Result<Vec<Option<&'s PortablePlan>>>;
    fn catalog(&self) -> Result<Box<dyn IndexCatalog<'s> + 's>>;
    /// What the shared checks found out about the use of the scan's indexes.
    fn index_use(&self) -> Result<IndexUse>;
    /// What this engine's checks of one scan share.
    fn prepared(&self) -> &Own::Prepared<'s>;
}

/// What the engine itself recorded about the scanned database: each observation, and the facts that a scan holds once.
/// The host leaves out what [`OwnChecks::is_about`] refuses, so a check can't forget to ask.
pub struct OwnFacts<'s, Own: OwnChecks> {
    pub observed: Vec<&'s Own>,
    pub recorded: Option<&'s Own::Recorded>,
    /// The failed statements that it wrote to its query log.
    pub failures: Vec<&'s LoggedFailure>,
}

impl<'s, Own: OwnChecks> OwnFacts<'s, Own> {
    /// The one fact of its kind. Two of them contradict each other, so neither counts.
    pub fn only<T>(&self, read: impl Fn(&'s Own) -> Option<&'s T>) -> Option<&'s T> {
        only_one(&self.observed, read)
    }
}

pub(crate) fn only_one<'s, Own, T>(facts: &[&'s Own], read: impl Fn(&'s Own) -> Option<&'s T>) -> Option<&'s T> {
    let mut found = facts.iter().filter_map(|fact| read(fact));
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

/// How well a scan knows what its indexes are used for.
#[derive(Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct IndexUse {
    pub catalog_available: bool,
    pub watched_a_week: bool,
    /// The clock of the counters. A table with a start of its own is counted since then.
    pub reading: CounterWindow,
    /// The indexes, by their position in the scan, that another one covers or that a rebuild brings back. Empty without
    /// the catalog.
    pub covered_or_rebuilt: Vec<usize>,
}

/// For an engine whose checks share nothing.
pub type NothingShared<'s> = PhantomData<&'s ()>;

/// Its place in the order that checks run in. Findings that rank the same keep this order in a report, and the first of
/// them heads their tile on the dashboard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckPlace {
    First,
    /// Directly before this check, whatever other engines run before it.
    Before(SharedCheck),
    After(SharedCheck),
}

/// Put the engines' own checks among the shared ones, where their engine wants them. `None` is an engine's check that still
/// stands in the host's table.
pub fn in_order<C: Copy>(
    shared: impl IntoIterator<Item = (Option<SharedCheck>, C)>,
    own: &[(CheckPlace, C)],
) -> Vec<C> {
    let at = |place: CheckPlace| own.iter().filter(move |(wanted, _)| *wanted == place).map(|(_, check)| *check);
    let mut order: Vec<C> = at(CheckPlace::First).collect();
    for (listed, check) in shared {
        order.extend(listed.into_iter().flat_map(|listed| at(CheckPlace::Before(listed))));
        order.push(check);
        order.extend(listed.into_iter().flat_map(|listed| at(CheckPlace::After(listed))));
    }
    order
}

pub struct OwnCheck<Own: OwnChecks> {
    pub declaration: &'static LazyLock<CheckDecl>,
    pub place: CheckPlace,
    /// Whether the scan has what the check is about, where a finished read alone doesn't say so.
    pub observed: Option<fn(&OwnFacts<'_, Own>) -> bool>,
    pub bind: for<'s> fn(&dyn OwnEvidence<'s, Own>) -> Result<BoundCheck<'s>>,
}

/// A check with the evidence of one scan.
pub type BoundCheck<'s> = Box<dyn Check + 's>;

/// What only this engine finds beside a check that every engine shares.
pub struct BesideShared<Own: OwnChecks> {
    pub check: SharedCheck,
    /// Its findings follow those of the shared check and belong to it, so it runs under the declaration that it gets
    /// here. `None` for a scan that has nothing for it.
    pub bind: for<'s> fn(&'static CheckDecl, &dyn OwnEvidence<'s, Own>) -> Result<Option<BoundCheck<'s>>>,
}

/// What an engine itself writes into its plans for whoever reads them.
pub struct PlanNotes<Own: OwnChecks> {
    /// The statistics that the plan was compiled with, each by its relation and its name.
    pub statistics: fn(&Own::Planned) -> Vec<(&PlanRelationName, &SqlIdent)>,
    /// What it warns about, beside what the shared rules see in any plan.
    pub warnings: fn(&WarnedPlan<'_>) -> NativeWarnings,
}

/// An engine's facts, and every check that only this engine has.
pub trait OwnChecks: Sized + 'static {
    /// The engine's list of its checks. Each of them has to run.
    type Listed: ListedCheck;
    type Recorded: 'static;
    /// What it measures about a statement and no other engine does. An empty type is an engine without such figures.
    type Measured: 'static;
    /// What it keeps on an index and no other engine does.
    type OnIndex: 'static;
    /// What it reads from a plan and no other engine does.
    type Planned: 'static;
    type Prepared<'s>: Default;
    const CHECKS: &'static [OwnCheck<Self>];
    /// What it adds to checks that every engine shares. The host runs each entry behind its check.
    const BESIDE: &'static [BesideShared<Self>];
    /// `None` is an engine whose plans have no such notes.
    const PLAN_NOTES: Option<PlanNotes<Self>>;
    /// Whether this fact is about the scanned database. A capture that was attached to a scan names its own target, and
    /// [`culprit_protocol::CollectionTarget`] compares the two. What the scan read itself is always about it.
    fn is_about(&self, server: &ServerInfo, scanned: Option<&DatabaseIdentity>) -> bool;
    /// What to add to the advice to keep a query on one plan. `None` if this server never does that by itself, or if nobody
    /// knows.
    fn pinning_note(facts: &OwnFacts<'_, Self>) -> Option<CatalogKey<'static>>;
    /// Whether the engine's tuning advice and this workload are about the same work. Only then may a finding of the one
    /// explain a finding of the other.
    fn advice_covers<P, C, V, W>(facts: &OwnFacts<'_, Self>, workload: &Workload<P, C, V, W>) -> bool;
    /// Judges the settings of this scan, for the check about settings that every engine shares. `None` is an engine
    /// that has nothing to say about its settings.
    fn settings_check<'s>(evidence: &dyn OwnEvidence<'s, Self>) -> Result<Option<Box<dyn Check + 's>>>;
}

/// What an engine's own catalog and optimizer say about new indexes.
pub trait OwnIndexAdvice: OwnChecks {
    /// Whether an index on this table may be advised at all.
    fn permits_index_on(facts: &OwnFacts<'_, Self>, catalog: CatalogRead<'_>, schema: &str, table: &str) -> bool;
    /// The indexes that the optimizer itself asked for.
    fn requested_indexes(
        evidence: &dyn OwnEvidence<'_, Self>,
        findings: &CatalogLinks<'_>,
    ) -> Result<Vec<IndexCandidate>>;
    /// The indexes that the engine itself recommends, for a digest. A finding whose statement was taken back also takes it
    /// from here.
    fn digest_indexes<'a, Facts: 'a>(
        facts: &OwnFacts<'_, Self>,
        indexes: &[IndexStat],
        findings: impl Iterator<Item = &'a Finding<Facts>> + Clone,
    ) -> DigestIndexes;
}

/// What an engine recommends in a digest, before it's counted and cut with the rest.
#[derive(Default)]
pub struct DigestIndexes {
    pub creates: Vec<DigestIndexCreate>,
    pub drops: Vec<DigestIndexDrop>,
}

/// The tables that a scan read, and how that read ended.
pub struct CatalogRead<'a> {
    pub sources: &'a [SourceOutcome],
    /// Each table's schema and name.
    pub tables: Box<dyn Iterator<Item = (&'a str, &'a str)> + 'a>,
}

#[cfg(test)]
mod tests;
