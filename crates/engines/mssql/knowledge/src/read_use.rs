//! What a read uses of the server that it asks, as far as its row says so.
//!
//! The check before a read stops it for a load that the read would add to. Only a read that says that it adds nothing to
//! one goes on in spite of it. Today a read can say that about the log alone.

/// One field for each resource that a read can say something about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadUse {
    pub log: LogUse,
}

impl ReadUse {
    /// For a read that says nothing about itself. Every limit stops it.
    pub const UNDECLARED: Self = Self { log: LogUse::Undeclared };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogUse {
    Undeclared,
    /// It writes nothing to the log of the database that it asks, so it takes no room there from others. What it keeps
    /// in a table variable goes to tempdb, which has a log of its own.
    WritesNone,
}
