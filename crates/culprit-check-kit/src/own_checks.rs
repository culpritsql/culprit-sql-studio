//! The checks that only one engine has.
//!
//! Core opens the scan, its catalog and its admitted plans. The engine decides from them and from the facts that it
//! recorded itself. Core goes through the engine's list and never asks for one certain check.

use crate::{
    Check, CheckDecl, ListedCheck, Scan, SharedCheck, engine_policy::AnalysisPolicies,
    index_findings::links::CatalogLinks, index_remedy::IndexCatalog,
};
use culprit_model::{
    ResolvedServer, Result, SectionProvenance, SourceOutcome, plan::PortablePlan, reports::advice::IndexCandidate,
    workload::LoggedFailure,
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
    /// The admitted plan of each statement, in the order of the scan's statements.
    fn plans(&self) -> Result<Vec<Option<&'s PortablePlan>>>;
    fn catalog(&self) -> Result<Box<dyn IndexCatalog<'s> + 's>>;
    /// What this engine's checks of one scan share.
    fn prepared(&self) -> &Own::Prepared<'s>;
}

/// What the engine itself recorded: each observation, and the facts that a scan holds once.
pub struct OwnFacts<'s, Own: OwnChecks> {
    pub observed: Vec<&'s Own>,
    pub recorded: Option<&'s Own::Recorded>,
    /// The failed statements that it wrote to its query log.
    pub failures: Vec<&'s LoggedFailure>,
}

impl<'s, Own: OwnChecks> OwnFacts<'s, Own> {
    /// The one fact of its kind. Two of them contradict each other, so neither counts.
    pub fn only<T>(&self, read: impl Fn(&'s Own) -> Option<&'s T>) -> Option<&'s T> {
        let mut found = self.observed.iter().filter_map(|fact| read(fact));
        let first = found.next()?;
        found.next().is_none().then_some(first)
    }
}

/// For an engine whose checks share nothing.
pub type NothingShared<'s> = PhantomData<&'s ()>;

/// Its place in the order that checks run in. Findings that rank the same keep this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckPlace {
    First,
    After(SharedCheck),
}

pub struct OwnCheck<Own: OwnChecks> {
    pub declaration: &'static LazyLock<CheckDecl>,
    pub place: CheckPlace,
    /// Whether the scan has what the check is about, where a finished read alone doesn't say so.
    pub observed: Option<fn(&OwnFacts<'_, Own>) -> bool>,
    pub bind: for<'s> fn(&dyn OwnEvidence<'s, Own>) -> Result<Box<dyn Check + 's>>,
}

/// An engine's facts, and every check that only this engine has.
pub trait OwnChecks: Sized + 'static {
    /// The engine's list of its checks. Each of them has to run.
    type Listed: ListedCheck;
    type Recorded: 'static;
    type Prepared<'s>: Default;
    const CHECKS: &'static [OwnCheck<Self>];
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
}

/// The tables that a scan read, and how that read ended.
pub struct CatalogRead<'a> {
    pub sources: &'a [SourceOutcome],
    /// Each table's schema and name.
    pub tables: Box<dyn Iterator<Item = (&'a str, &'a str)> + 'a>,
}
