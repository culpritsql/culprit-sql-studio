//! What a read of any engine says about itself and about the rows that it saves.
//!
//! An engine lists its reads in one table, and nothing else names them. Each read declares itself with these types, and
//! what only its engine knows stands beside them in a type of the engine. Nothing here has a default, so a read that
//! forgets something doesn't compile.
mod checked;
mod facts;
mod rows;
#[cfg(any(test, feature = "native-test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;

pub use checked::{CheckedRow, CheckedRows, count_with_checked, with_checked};
pub use facts::RowsOfReads;
pub use rows::{AnyRow, MaskedText, NestedTexts, ReadRow, Shared, Texts};

use crate::{
    RecipePurpose,
    recipes::RecipeSubject,
    scan_sources::{ArchiveSources, contains_id},
};
use culprit_model::{Result, error::SourceRefusal, i18n::CatalogKey, plan::digest};
use std::marker::PhantomData;

/// The name of a read in schedules, logs and incidents. It knows its read, so one recipe can't take what it doesn't say
/// from another one.
pub struct ReadId<Read> {
    name: &'static str,
    read: PhantomData<fn() -> Read>,
}

impl<Read> ReadId<Read> {
    pub const fn new(name: &'static str) -> Self {
        Self { name, read: PhantomData }
    }

    pub const fn name(&self) -> &'static str {
        self.name
    }
}

/// How long a capture stands for the present state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Repeats {
    /// A new connection reads it by itself, and again after this time.
    EverySeconds(u32),
    /// The same, but the dataset isn't the engine's own, so a collector reads it equally often on every engine.
    AsForEveryEngine,
    /// Only for the question that asked for it.
    WhenAsked,
}

impl Repeats {
    pub const fn seconds(self) -> Option<u32> {
        match self {
            Self::EverySeconds(seconds) => Some(seconds),
            Self::AsForEveryEngine | Self::WhenAsked => None,
        }
    }

    /// A schedule takes its reads by their purpose. So a read that says how often it repeats can't be missing there.
    pub const fn assert_fits(self, purpose: RecipePurpose, has_own_dataset: bool) {
        assert!(
            purpose.serves(RecipePurpose::Baseline) != matches!(self, Self::WhenAsked),
            "a baseline says how often it repeats, and every other read only answers a question"
        );
        assert!(
            match self {
                Self::EverySeconds(seconds) => has_own_dataset && seconds > 0,
                Self::AsForEveryEngine => !has_own_dataset,
                Self::WhenAsked => true,
            },
            "a read says itself how often it repeats if only its engine has the dataset"
        );
    }
}

/// Whether a collector may send the read without somebody who asks for it. `Servers` names the servers that this was
/// decided for, in the words of the engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approval<Servers> {
    /// The engine's `measured_cost` has the numbers of its statements on each of these servers.
    Measured(Servers),
    /// It's approved on these servers, but nobody can look up what it costs there, or one of its statements can take longer
    /// than it may. With the reason.
    WithoutNumbers(Servers, &'static str),
    /// Only somebody who asks for it gets it. With the reason.
    NotYet(&'static str),
}

impl<Servers: Copy> Approval<Servers> {
    pub const fn servers(&self) -> Option<Servers> {
        match self {
            Self::Measured(servers) | Self::WithoutNumbers(servers, _) => Some(*servers),
            Self::NotYet(_) => None,
        }
    }
}

/// Whether a database that nobody can write to answers the read, such as a standby or a copy that only serves reads.
///
/// The reasons are for the user, in the words of the engine. `Promises::on_standby` compares them with what a server says.
#[derive(Clone, Copy, Debug)]
pub enum OnStandby {
    /// As much as the primary.
    Answers,
    /// Only the primary has a part of it. The report of the read says so.
    WithoutAPart(CatalogKey<'static>),
    /// Only the primary has it.
    Nothing(CatalogKey<'static>),
}

impl OnStandby {
    /// Before the statements of the read. `writable` is `None` if the server doesn't say it, which refuses nothing here.
    pub fn admits(self, writable: Option<bool>) -> Result<()> {
        match self {
            Self::Nothing(words) if writable == Some(false) => {
                Err(culprit_model::locate_error!(SourceRefusal::only_on_primary(words).into_error()))
            }
            _ => Ok(()),
        }
    }

    /// What a copy doesn't have, for the report of the read.
    pub const fn lacks(self) -> Option<CatalogKey<'static>> {
        match self {
            Self::Answers => None,
            Self::WithoutAPart(words) | Self::Nothing(words) => Some(words),
        }
    }
}

/// The version of a recipe that sends several reads: a print of their names and versions. So it changes whenever a read is
/// added, removed or changed, and nobody can forget that. The same reads always give the same number. Nobody may ask which
/// of two versions is the newer one.
pub fn version_of_group<'a>(reads: impl IntoIterator<Item = (&'a str, u32)>) -> u32 {
    let listed: String = reads.into_iter().map(|(name, version)| format!("{name} {version}\n")).collect();
    let print = digest(listed.as_bytes());
    // No recipe has the version 0.
    u32::from_str_radix(&print[..8], 16).map_or(1, |version| version.max(1))
}

/// What a read of the table says to everybody, without the type of the read.
#[derive(Clone, Copy, Debug)]
pub struct ListedRead {
    pub id: &'static str,
    pub purpose: RecipePurpose,
    pub on_standby: OnStandby,
    pub subjects: &'static [RecipeSubject],
    /// The names of its rows and of its coverage.
    pub sources: &'static [&'static str],
}

/// The IDs of the reads that only answer a question. The schedule has all others.
pub const fn when_asked<const N: usize>(reads: &[ListedRead]) -> [&'static str; N] {
    let (mut ids, mut count, mut at) = ([""; N], 0, 0);
    while at < reads.len() {
        if !reads[at].purpose.serves(RecipePurpose::Baseline) {
            ids[count] = reads[at].id;
            count += 1;
        }
        at += 1;
    }
    assert!(count == N, "count_when_asked counts the same reads");
    ids
}

pub const fn count_when_asked(reads: &[ListedRead]) -> usize {
    let (mut count, mut at) = (0, 0);
    while at < reads.len() {
        count += !reads[at].purpose.serves(RecipePurpose::Baseline) as usize;
        at += 1;
    }
    count
}

/// The sources of the table that the archive of a scan has no place for, each of them once.
pub const fn outside_archive<const N: usize>(reads: &[ListedRead], archive: &ArchiveSources) -> [&'static str; N] {
    let (mut sources, mut count, mut read) = ([""; N], 0, 0);
    while read < reads.len() {
        let mut position = 0;
        while position < reads[read].sources.len() {
            if is_first_outside(reads, archive, read, position) {
                sources[count] = reads[read].sources[position];
                count += 1;
            }
            position += 1;
        }
        read += 1;
    }
    assert!(count == N, "count_outside_archive counts the same sources");
    sources
}

pub const fn count_outside_archive(reads: &[ListedRead], archive: &ArchiveSources) -> usize {
    let (mut count, mut read) = (0, 0);
    while read < reads.len() {
        let mut position = 0;
        while position < reads[read].sources.len() {
            count += is_first_outside(reads, archive, read, position) as usize;
            position += 1;
        }
        read += 1;
    }
    count
}

/// Whether the archive has no place for this source of the read, and no read before it has the source too.
const fn is_first_outside(reads: &[ListedRead], archive: &ArchiveSources, read: usize, position: usize) -> bool {
    let source = reads[read].sources[position];
    let mut before = 0;
    while before < read {
        if contains_id(reads[before].sources, source) {
            return false;
        }
        before += 1;
    }
    !archive.accounts_for(source)
}
