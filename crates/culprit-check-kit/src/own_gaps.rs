//! What a scan lacks before the shared checks can judge it, as only the engine's own facts can say.
//!
//! What every scan of an engine has in common is declared in its [`EvidencePolicy`]. These questions need the scan itself.

use crate::evidence::requirements::EvidencePolicy;
use culprit_model::LocalizedText;

pub trait OwnGaps<Scan: ?Sized> {
    /// Why the settings of this scan can't be judged, although they were read.
    fn settings_problem(scan: &Scan) -> Option<LocalizedText>;
    /// Why the indexes of the tables that `judged` accepts by schema and name are not known well enough.
    fn index_catalog_problem(scan: &Scan, judged: Judged<'_>) -> Option<LocalizedText>;
    /// Whether the engine itself counted how often it repeated this statement.
    fn counts_retries(scan: &Scan, query_id: &str) -> bool;
}

/// Asks for a table and its index whether a rule judges it.
pub type Judged<'a> = &'a dyn Fn(&str, &str) -> bool;

/// The answers of one engine, for a rule that doesn't know the type of its facts.
pub struct GapAnswers<Scan: ?Sized> {
    settings_problem: fn(&Scan) -> Option<LocalizedText>,
    index_catalog_problem: fn(&Scan, Judged<'_>) -> Option<LocalizedText>,
    counts_retries: fn(&Scan, &str) -> bool,
}

impl<Scan: ?Sized> GapAnswers<Scan> {
    pub fn of<Own: OwnGaps<Scan>>() -> Self {
        Self {
            settings_problem: Own::settings_problem,
            index_catalog_problem: Own::index_catalog_problem,
            counts_retries: Own::counts_retries,
        }
    }
}

impl<Scan: ?Sized> Clone for GapAnswers<Scan> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<Scan: ?Sized> Copy for GapAnswers<Scan> {}

/// What an engine says about the evidence of a scan.
pub struct EngineEvidence<Scan: ?Sized> {
    pub policy: EvidencePolicy,
    /// `None` if nothing that only this engine records decides whether a scan can be judged.
    pub own: Option<GapAnswers<Scan>>,
}

impl<Scan: ?Sized> EngineEvidence<Scan> {
    /// An engine that says it all in its policy.
    pub fn declared(policy: EvidencePolicy) -> Self {
        Self { policy, own: None }
    }

    /// See [`OwnGaps::settings_problem`]. `None` as well if the engine has no answers of its own.
    pub fn settings_problem(&self, scan: &Scan) -> Option<LocalizedText> {
        (self.own?.settings_problem)(scan)
    }

    /// See [`OwnGaps::index_catalog_problem`]. `None` as well if the engine has no answers of its own.
    pub fn index_catalog_problem(&self, scan: &Scan, judged: Judged<'_>) -> Option<LocalizedText> {
        (self.own?.index_catalog_problem)(scan, judged)
    }

    /// See [`OwnGaps::counts_retries`].
    pub fn counts_retries(&self, scan: &Scan, query_id: &str) -> bool {
        self.own.is_some_and(|own| (own.counts_retries)(scan, query_id))
    }
}
