//! What only one engine knows about a scan, a table, an index or a statement. The unions of these facts are generated.
//! What belongs in a shared copy, and whether the facts fit the scan, each engine answers itself. No trait here has a
//! default, so an engine with new facts has to decide.
use crate::{DatabaseIdentity, GrammarProfile, Result, ServerInfo, i18n::Message};

pub trait ShareOwn {
    /// Hide what a shared copy may not show.
    fn share(&mut self, grammar: &GrammarProfile);
}

/// A read that only one engine makes and that a scan keeps whole. A shared copy has all of it or a gap.
pub trait ShareRead: Sized {
    /// The source that gets the gap.
    const SOURCE: &'static str;
    /// What the gap says.
    fn refusal() -> Message;
    /// The read for a shared copy, or an error if it isn't a consistent read of `database`.
    fn share(self, database: &str) -> Result<Self>;
}

pub trait DescribesScan {
    /// Refuse facts of another database than the one that the scan names.
    fn validate(&self, server: &ServerInfo, identity: Option<&DatabaseIdentity>) -> Result<()>;
}
