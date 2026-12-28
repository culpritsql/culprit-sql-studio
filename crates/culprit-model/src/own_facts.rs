//! What only one engine knows about a scan, a table, an index or a statement. The unions of these facts are generated.
//! What belongs in a shared copy, and whether the facts fit the scan, each engine answers itself. No trait here has a
//! default, so an engine with new facts has to decide.
use crate::{DatabaseIdentity, GrammarProfile, Result, ServerInfo};

pub trait ShareOwn {
    /// Hide what a shared copy may not show.
    fn share(&mut self, grammar: &GrammarProfile);
}

pub trait DescribesScan {
    /// Refuse facts of another database than the one that the scan names.
    fn validate(&self, server: &ServerInfo, identity: Option<&DatabaseIdentity>) -> Result<()>;

    /// Whether the scan retained a read of the engine's plan cache.
    fn has_plan_cache(&self) -> bool;
}

pub trait OwnTable {
    /// The parts that a plan can name in place of the table, each by its schema and name.
    fn parts(&self) -> Vec<(&str, &str)>;
}

#[cfg(not(culprit_browser_catalog))]
pub trait OwnQuery {
    /// Retained per-compilation working memory for this statement, if measured.
    fn compilation_memory(&self) -> Option<crate::resources::CompilationMemory>;
}
