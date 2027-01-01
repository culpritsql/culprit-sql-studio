//! What a read of the PostgreSQL family says about itself, and what follows from that without the type of the read.
//!
//! Each engine lists its reads in a table of its own. `Server` is how it describes one of its servers, as far as the
//! statements of a read depend on it. Nothing here has a default, so a read that forgets something doesn't compile.
use culprit_model::{
    Result,
    error::DeclaredRight,
    releases::{Release, Releases},
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, RecipePurpose,
    declared_reads::{Approval, ListedRead, OnStandby, ReadId, Repeats},
    recipes::{RecipeSubject, SentByRead},
};

#[cfg(any(test, feature = "native-test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;

/// What a read asks, what it may spend and who may ask it.
pub struct Recipe<Read> {
    pub id: ReadId<Read>,
    /// Goes up when the statements or the meaning of a row change.
    pub version: u32,
    pub purpose: RecipePurpose,
    pub subjects: &'static [RecipeSubject],
    pub repeats: Repeats,
    /// The releases on which the built-in safety policy covers the read. It signs the statements of each one that is known.
    pub approval: Approval<Releases>,
    pub on_standby: OnStandby,
    /// The names of its rows and of its coverage, on any release and for any login. Saved reports hold them.
    pub sources: &'static [&'static str],
    /// The most that one capture may cost. A caller can only ask for less.
    pub limit: CollectionBudget,
    /// What the login needs. A refusal names it.
    pub rights: &'static [DeclaredRight],
}

/// Every statement that a read with this limit can send to such a server, in the order of their first use.
pub type Statements<Server> = fn(&CollectionBudget, &Server) -> Result<Vec<String>>;

/// One row of an engine's table, without the type of its read.
pub struct Declared<Server: 'static> {
    pub id: &'static str,
    pub version: u32,
    pub purpose: RecipePurpose,
    pub subjects: &'static [RecipeSubject],
    pub repeats: Repeats,
    pub approval: Approval<Releases>,
    pub on_standby: OnStandby,
    pub sources: &'static [&'static str],
    pub limit: CollectionBudget,
    pub rights: &'static [DeclaredRight],
    statements: Statements<Server>,
}

impl<Server> Declared<Server> {
    /// `has_own_dataset` says whether only this engine has the dataset that the read fills.
    pub const fn of<Read>(recipe: Recipe<Read>, has_own_dataset: bool, statements: Statements<Server>) -> Self {
        let Recipe { id, version, purpose, subjects, repeats, approval, on_standby, sources, limit, rights } = recipe;
        repeats.assert_fits(purpose, has_own_dataset);
        let id = id.name();
        Self { id, version, purpose, subjects, repeats, approval, on_standby, sources, limit, rights, statements }
    }

    pub const fn listed(&self) -> ListedRead {
        let Self { id, purpose, on_standby, subjects, sources, .. } = self;
        ListedRead { id, purpose: *purpose, on_standby: *on_standby, subjects, sources }
    }

    /// The releases on which the built-in safety policy covers this read.
    pub const fn approved(&self) -> Releases {
        match self.approval.servers() {
            Some(releases) => releases,
            None => Releases::NONE,
        }
    }

    /// Whether the built-in safety policy covers this read on some release.
    pub const fn is_guarded(&self) -> bool {
        self.approval.servers().is_some()
    }

    /// Every statement that the read can send to this server. Object names in them are examples, and another budget changes
    /// only the numbers.
    pub fn statements(&self, server: &Server) -> Result<Vec<String>> {
        (self.statements)(&self.limit, server)
    }

    /// What one capture may cost when its caller asks for this much.
    pub fn bounded(&self, requested: &CollectionBudget) -> CollectionBudget {
        requested.intersection(&self.limit)
    }
}

/// The releases on which the built-in safety policy covers the read with this ID. An unknown read is covered on none.
pub fn approved<Server>(reads: &[Declared<Server>], recipe: &str) -> Releases {
    reads.iter().find(|read| read.id == recipe).map_or(Releases::NONE, Declared::approved)
}

/// The product that an engine reads.
pub struct Product<Server> {
    /// As its maker writes it.
    pub name: &'static str,
    /// The releases that the statements are written for, the oldest first. A later one gets those of the last.
    pub releases: &'static [Release],
    /// A server of this release that has every instrument.
    pub example: fn(&Release) -> Server,
}

impl<Server> Product<Server> {
    /// Refuses a server that the approval doesn't cover. A read that a person starts has no approval and goes to every server.
    pub fn admit(&self, approved: Option<Releases>, version: &[u32]) -> Result<()> {
        approved.map_or(Ok(()), |approved| approved.admit(self.name, self.releases, version))
    }

    /// What the built-in safety policy signs: each statement once, in the order of the releases.
    pub fn guarded_templates(&self, read: &Declared<Server>) -> Result<Vec<String>> {
        let releases = read.approval.servers().ok_or_else(|| CollectionStop::InvalidPage.error())?;
        let mut templates = Vec::new();
        for release in releases.among(self.releases) {
            for statement in read.statements(&(self.example)(release))? {
                if !templates.contains(&statement) {
                    templates.push(statement);
                }
            }
        }
        Ok(templates)
    }

    /// What each read sends to every known release. One that needs a later release sends nothing to the others and says so.
    pub fn sent(&self, reads: &[Declared<Server>]) -> Vec<SentByRead> {
        let to_all = |read: &Declared<Server>| {
            self.releases
                .iter()
                .filter_map(|release| read.statements(&(self.example)(release)).ok())
                .flatten()
                .collect()
        };
        reads.iter().map(|read| SentByRead { id: read.id, statements: to_all(read) }).collect()
    }
}

/// The investigations that nobody has approved yet, each with the reason. No case can ask for one of them.
pub const fn unasked<Server, const N: usize>(
    reads: &'static [Declared<Server>],
) -> [(&'static str, &'static [&'static str]); N] {
    let (mut found, mut count, mut at) = ([("", [].as_slice()); N], 0, 0);
    while at < reads.len() {
        if let Some(reason) = reason_of_unasked(&reads[at]) {
            found[count] = (reason, std::slice::from_ref(&reads[at].id));
            count += 1;
        }
        at += 1;
    }
    assert!(count == N, "count_unasked counts the same reads");
    found
}

pub const fn count_unasked<Server>(reads: &[Declared<Server>]) -> usize {
    let (mut count, mut at) = (0, 0);
    while at < reads.len() {
        count += reason_of_unasked(&reads[at]).is_some() as usize;
        at += 1;
    }
    count
}

const fn reason_of_unasked<Server>(read: &Declared<Server>) -> Option<&'static str> {
    match read.approval {
        Approval::NotYet(reason) if read.purpose.serves(RecipePurpose::Investigation) => Some(reason),
        _ => None,
    }
}
