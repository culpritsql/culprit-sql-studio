//! Whether somebody still builds an index that the server calls invalid.
//!
//! An index stays invalid until its concurrent build ends, and for good if the build fails. Only what a failed build left
//! behind may be dropped: a drop waits for a running build, and then drops the index that somebody just waited for.

use culprit_model::IndexState;

/// The column of a read, and the property of a saved index, with what the server knew about its build.
pub const ANSWER: &str = "build";
pub const RUNNING: &str = "running";
pub const LEFT: &str = "left";
pub const INCOMPLETE: &str = "incomplete";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexBuild {
    Finished,
    Running,
    /// A build may run where the read couldn't see it.
    Unseen,
    /// Nobody was building it.
    Left,
    /// It's the index of a partitioned table, and not every partition has its part. Nobody builds such an index itself.
    Incomplete,
}

impl IndexBuild {
    /// `answer` is what the read says of an index that isn't `usable`. Without one, nobody has looked for a build.
    pub fn of(usable: bool, answer: Option<&str>) -> Self {
        match answer {
            _ if usable => Self::Finished,
            Some(RUNNING) => Self::Running,
            Some(LEFT) => Self::Left,
            Some(INCOMPLETE) => Self::Incomplete,
            _ => Self::Unseen,
        }
    }

    /// An index that is being built counts as there already, so that nobody is told to create it a second time.
    pub fn is_disabled(self) -> bool {
        matches!(self, Self::Unseen | Self::Left | Self::Incomplete)
    }

    /// What only the read of the index can know about its state.
    pub fn state(self) -> Option<IndexState> {
        match self {
            Self::Running => Some(IndexState::Building),
            Self::Unseen => Some(IndexState::MaybeBuilding),
            Self::Incomplete => Some(IndexState::Incomplete),
            Self::Finished | Self::Left => None,
        }
    }

    /// Nothing can read an index before its build ends, so its zero says nothing.
    pub fn counts_reads(self) -> bool {
        matches!(self, Self::Finished | Self::Left)
    }
}

#[cfg(test)]
mod tests;
