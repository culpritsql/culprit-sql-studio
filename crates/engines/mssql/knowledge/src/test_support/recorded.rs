//! Servers that answer a read as its declaration recorded it. So a new read needs no script of its own.
use super::elastic_pool;
use crate::{
    SqlServerVersion,
    activity::reads::{
        IdentityDetail,
        held::database_context::fixture::epoch_fields,
        roster::fixture::{SHOWS_THEM, asks_who_is_there},
        visibility::SERVER_STATE,
    },
    backup_history::fixture::{DATABASE, PHYSICAL, azure_authority, local},
    capture_recipes::CaptureRead,
    catalog::reads::settings::fixture::identity,
    instance::{
        AUTHORITY_CHECKS,
        fixture::{azure_metadata, epoch, metadata},
    },
    local_source,
    plan_cache::reads::cache_entry_memory::fixture::AT,
    query_store::{
        identity::query_id_generation,
        reads::{catalog_sql::EDITION, history::state_fixture::pressure},
    },
    reads::{
        Answers, Hidden, ONE_ROW_A_PAGE, PartWithRights, RECORDED_DATABASE, Tried, WITHOUT_RIGHT, failure, is_refusal,
        recorded_version,
    },
    resources::reads::history::{
        fixture::instance_pressure_row,
        pool::{
            fixture::{current_member, members, pressure as pool_pressure, process_start},
            native::MEMBERS,
        },
    },
    rights::{Permission, Platform, Right, Rights, View},
    row::{NativeRow, Val, integer, replace},
    safety::{Admission, Owner},
    session::{CLOCK, ReadError, scripted::refusal},
    sql_parameter::SqlParameter,
    statement_texts,
};
use culprit_model::{ErrorCode, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::{CollectionSubject, QueryIdGeneration, recipes::RecipeSubject};
use std::collections::{BTreeMap, BTreeSet};

pub const HOST: &str = "fixture.invalid";
pub const PORT: u16 = 1433;
/// The time on the clock of each of them.
pub const RECORDED_AT: &str = AT;

/// A server of each product that a read can admit. Its other editions answer like the first one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Product {
    SqlServer,
    /// Other releases than the usual one. A recording is played on them if it says so, or if somebody asks for them.
    SqlServer2017,
    SqlServer2019,
    SqlServer2025,
    ManagedInstance,
    AzureDatabase,
    /// Its requests say how much they read from page servers.
    Hyperscale,
    /// An older one, whose requests don't say it.
    HyperscaleWithoutPageReads,
    /// A database whose service tier the login can't see.
    HiddenTier,
    ElasticPool,
}

/// Every release that a recording can be played on.
const RELEASES: [Product; 4] =
    [Product::SqlServer2017, Product::SqlServer2019, Product::SqlServer, Product::SqlServer2025];

impl Product {
    pub fn of_release(major: i64) -> Self {
        let release = RELEASES.into_iter().find(|release| release.major() == major);
        release.unwrap_or_else(|| panic!("no server has the version {major}"))
    }

    pub const fn edition(self) -> i64 {
        match self {
            Self::SqlServer | Self::SqlServer2017 | Self::SqlServer2019 | Self::SqlServer2025 => 3,
            Self::AzureDatabase
            | Self::Hyperscale
            | Self::HyperscaleWithoutPageReads
            | Self::HiddenTier
            | Self::ElasticPool => 5,
            Self::ManagedInstance => 8,
        }
    }

    /// Its answer to [`page_server_reads::CAPABILITY`](crate::activity::reads::page_server_reads).
    const fn page_server_reads(self) -> i64 {
        match self {
            Self::SqlServer
            | Self::SqlServer2017
            | Self::SqlServer2019
            | Self::SqlServer2025
            | Self::ManagedInstance
            | Self::AzureDatabase
            | Self::ElasticPool => 0,
            Self::Hyperscale => 1,
            Self::HiddenTier => 2,
            Self::HyperscaleWithoutPageReads => 3,
        }
    }

    const fn major(self) -> i64 {
        match self {
            Self::SqlServer => 16,
            Self::SqlServer2017 => 14,
            Self::SqlServer2019 => 15,
            Self::SqlServer2025 => 17,
            _ => 12,
        }
    }

    /// The release that such a server says it is.
    pub fn release(self) -> SqlServerVersion {
        let major = u32::try_from(self.major()).expect("a major version");
        SqlServerVersion::from_native(self.edition(), major).expect("a release of SQL Server")
    }

    /// The server that a recording is about. None if it is about another one than this.
    fn of_recording(self, recording: &Answers) -> Option<Self> {
        let Some(major) = recorded_version(recording) else { return Some(self) };
        let release = Self::of_release(major);
        (self == Self::SqlServer).then_some(release)
    }

    /// The one that shows what this right is for. SQL Server has other names for some of them since 2022. An older release can
    /// have less to say, and then it can't show either what a right with the same name everywhere hides.
    pub fn with_the_same(self, right: Permission) -> Self {
        match self {
            Self::SqlServer2025 => Self::SqlServer,
            Self::SqlServer2017 | Self::SqlServer2019 if right == Lacks::DEFINITION => Self::SqlServer,
            Self::SqlServer2019 => Self::SqlServer2017,
            _ => self,
        }
    }

    /// What the declared rights call it, the most exact name first.
    const fn platforms(self) -> &'static [Platform] {
        match self {
            Self::SqlServer | Self::SqlServer2025 => &[Platform::Since2022],
            Self::SqlServer2017 | Self::SqlServer2019 => &[Platform::Before2022],
            Self::ManagedInstance => &[Platform::ManagedInstance],
            Self::AzureDatabase | Self::Hyperscale | Self::HyperscaleWithoutPageReads | Self::HiddenTier => {
                &[Platform::Azure]
            }
            Self::ElasticPool => &[Platform::ElasticPool, Platform::Azure],
        }
    }

    /// The declared one of this product.
    fn right(self, rights: Rights) -> Option<Right> {
        let on = |platform| rights.each().find(|right| right.on.contains(platform));
        self.platforms().iter().find_map(on).or_else(|| rights.each().find(|right| right.on.is_empty()))
    }
}

/// The parts of a statement, and the rows that it gets.
type Answer = (&'static [&'static str], Vec<NativeRow>);

/// A right that the login of a server doesn't have.
#[derive(Clone, Debug)]
pub struct Lacks {
    pub right: Permission,
    pub needed: Needed,
    /// The rights that this login surely has. Some statements accept one of them instead.
    pub has: Vec<Permission>,
}

/// What a login can't have without a right.
#[derive(Clone, Debug)]
pub enum Needed {
    /// Even the proof of the owner and the look at the load. Many of them can be read with less than the read itself needs.
    ByTheProof,
    ByTheRead,
    /// Only these parts of the answer, because a login lacks a right for all of them. The server refuses nothing.
    ByParts(Vec<&'static PartWithRights>),
    /// What a pool keeps from a login without a role, whatever the read declares.
    InAPool {
        parts: Vec<&'static PartWithRights>,
        /// Whether the read says that nothing of it is there without the role.
        for_all: bool,
    },
    /// Only when the server was started. Real pools are less strict than the pages about them.
    ForTheStart,
}

impl Lacks {
    pub const DEFINITION: Permission = Permission::Database(View::Definition);

    /// What the server says instead. `None` if the login needs no such right for this statement.
    fn answer(
        &self,
        sql: &str,
        proof: bool,
        results: &[Vec<NativeRow>],
    ) -> Option<Result<Vec<Vec<NativeRow>>, ReadError>> {
        let sql = &sql.replace(local_source::ITS_OWN_SESSION, "");
        let in_the_code = |name: &str| sql.split('\'').step_by(2).any(|code| mentions(code, name));
        // A name alone in quotes is only a question about it. In a longer text it's part of a statement that the server builds.
        let in_a_text =
            |name: &str| sql.split('\'').skip(1).step_by(2).any(|text| mentions(text, name) && text.contains(' '));
        let reads = |name: &str| in_the_code(name) || in_a_text(name);
        if proof && matches!(self.needed, Needed::InAPool { .. } | Needed::ForTheStart) {
            let hidden = |rows: &Vec<NativeRow>| self.without(&[&Hidden::ServerStart], sql, rows);
            let kept: Vec<_> = results.iter().map(hidden).collect();
            return kept.iter().any(Option::is_some).then(|| {
                Ok(kept.into_iter().zip(results).map(|(kept, whole)| kept.unwrap_or(whole.clone())).collect())
            });
        }
        if matches!(self.needed, Needed::ForTheStart) {
            return None;
        }
        if let Needed::InAPool { parts, .. } = &self.needed {
            let closed = elastic_pool::closed(sql);
            if !closed.ends.is_empty() {
                return Some(Err(refusal(ErrorCode::PermissionDenied, 300)));
            }
            if closed.costs.is_empty() {
                return None;
            }
            let hides: Vec<_> = parts.iter().flat_map(|part| part.hides).collect();
            let kept: Vec<_> = results.iter().map(|rows| self.without(&hides, sql, rows)).collect();
            return kept.iter().any(Option::is_some).then(|| {
                Ok(kept.into_iter().zip(results).map(|(kept, whole)| kept.unwrap_or(whole.clone())).collect())
            });
        }
        if let Needed::ByParts(parts) = &self.needed {
            // Only the proof asks when the server started. What else a part hides is in the statements of the read.
            let is_here = |hidden: &&Hidden| matches!(hidden, Hidden::ServerStart) == proof;
            let hides: Vec<_> = parts.iter().flat_map(|part| part.hides).filter(is_here).collect();
            if hides.iter().any(|hidden| matches!(hidden, Hidden::View(view) if reads(view))) {
                return Some(Err(refusal(ErrorCode::PermissionDenied, 300)));
            }
            let kept: Vec<_> = results.iter().map(|rows| self.without(&hides, sql, rows)).collect();
            let whole = || results.iter().cloned();
            return kept
                .iter()
                .any(Option::is_some)
                .then(|| Ok(kept.into_iter().zip(whole()).map(|(kept, whole)| kept.unwrap_or(whole)).collect()));
        }
        if self.right != Self::DEFINITION {
            if proof && matches!(self.needed, Needed::ByTheRead) {
                return None;
            }
            let asks = || asked_rights(sql).any(|(right, _)| self.is(right));
            // A statement that the server builds can ask for the right before.
            let refuses = |kept_from: &str| in_the_code(kept_from) || in_a_text(kept_from) && !asks();
            let number = match self.right {
                // The right to read a table ends with its name.
                Permission::Rows(_) => refuses(self.right.name().rsplit(' ').next().unwrap()).then_some(229),
                // Without the right to every name the server leaves rows out and refuses nothing.
                Permission::Server(View::Definition) | Permission::DatabaseNames => None,
                _ if self.is_state() => refuses("sys.dm_").then_some(300),
                other => panic!("no recording says what a login without {} gets", other.name()),
            };
            if let Some(number) = number {
                return Some(Err(refusal(ErrorCode::PermissionDenied, number)));
            }
        }
        // The catalog refuses nothing. It leaves out what the login may not see, unless the statement asks for the right.
        let columns: Vec<_> =
            asked_rights(sql).filter(|(right, _)| self.is(right)).map(|(_, column)| (column, Val::Int(0))).collect();
        let without = |rows: &Vec<NativeRow>| rows.iter().map(|row| replace(row, &columns)).collect();
        (!columns.is_empty()).then(|| Ok(results.iter().map(without).collect()))
    }

    /// The same rows without the parts. `None` if this statement has nothing of them.
    fn without(&self, hides: &[&Hidden], sql: &str, rows: &[NativeRow]) -> Option<Vec<NativeRow>> {
        let no = |(right, column): &(&str, &str)| *right == self.right.name() && !self.has_another(sql, column);
        let said = asked_rights(sql).filter(no).map(|(_, column)| column);
        let has_the_role = asked_role(sql).filter(|_| self.right == ROLE);
        let mut columns: Vec<_> = said.chain(has_the_role).map(|column| (column, Val::Int(0))).collect();
        let mut kept: Vec<_> = rows.iter().collect();
        for hidden in hides {
            match hidden {
                Hidden::Column(name) => columns.push((name, Val::Null)),
                Hidden::Refusal(name) => columns.push((name, Val::Int(300))),
                Hidden::Rows(hides) => kept.retain(|row| !hides(row)),
                Hidden::ServerStart => columns.extend(epoch_fields(false)),
                Hidden::View(_) => {}
            }
        }
        let is_shown = |row: &NativeRow| {
            row.columns()
                .any(|(name, value)| columns.iter().any(|(hidden, without)| *hidden == name && without != value))
        };
        let is_withheld = kept.len() < rows.len() || kept.iter().any(|row| is_shown(row));
        is_withheld.then(|| kept.into_iter().map(|row| replace(row, &columns)).collect())
    }

    /// Whether the login has another right that answers the same question of the statement.
    fn has_another(&self, sql: &str, column: &str) -> bool {
        let is_it =
            |(right, answers): (&str, &str)| answers == column && self.has.iter().any(|has| has.name() == right);
        sql.contains(" OR HAS_PERMS_BY_NAME(") && asked_rights(sql).any(is_it)
    }

    /// Whether a statement that asks for this right asks for the missing one.
    fn is(&self, right: &str) -> bool {
        right == self.right.name() || self.is_state() && STATE.iter().any(|state| state.name() == right)
    }

    fn is_state(&self) -> bool {
        self.right.shows_a_state()
    }

    /// Whether the statement goes on without the right, because it looks for it first or catches the refusal.
    fn is_expected(&self, sql: &str) -> bool {
        self.right != Self::DEFINITION
            && (sql.contains("BEGIN CATCH") || asked_rights(sql).any(|(right, _)| self.is(right)))
    }
}

/// The rights to see a state have several names for the same thing, and the server refuses a read without them.
const STATE: [Permission; 4] = [
    Permission::Server(View::State),
    Permission::Server(View::PerformanceState),
    Permission::Database(View::State),
    Permission::Database(View::PerformanceState),
];

/// The one that a statement asks for by this name.
fn asked_for(name: &str) -> Permission {
    let of = |shows| [Permission::Server(shows), Permission::Database(shows)];
    let views = [View::State, View::PerformanceState, View::SecurityState, View::Definition].into_iter().flat_map(of);
    let mut known = views.chain([Permission::DatabaseNames]);
    known.find(|right| right.name() == name).unwrap_or_else(|| panic!("{name} isn't a declared right"))
}

/// Whether the text has this name, or a longer one if it ends with `_`. So `sysjobs` isn't in `sysjobsteps`.
pub(super) fn mentions(text: &str, name: &str) -> bool {
    let goes_on = |after: &str| after.starts_with(|next: char| next.is_ascii_alphanumeric() || next == '_');
    text.match_indices(name).any(|(at, _)| name.ends_with('_') || !goes_on(&text[at + name.len()..]))
}

/// Each right that a statement asks for with `HAS_PERMS_BY_NAME`, and the column that says whether the login has it. A right
/// that only decides which rows there are has no column.
fn asked_rights<'a>(sql: &'a str) -> impl Iterator<Item = (&'a str, &'a str)> {
    sql.match_indices("HAS_PERMS_BY_NAME(").filter_map(move |(at, question)| {
        let (before, after) = (&sql[..at], &sql[at + question.len()..]);
        let after = after.split(" UNION ").next()?;
        let right = inside(after).split('\'').find(|right| right.starts_with("VIEW "))?;
        let column = match before.strip_suffix(" int=").and_then(|before| before.rsplit_once('@')) {
            Some((_, variable)) => sql.split_once(&format!("@{variable} AS "))?.1,
            // The first name after a cast's own `AS bit`.
            None => after.split(" AS ").skip(1).find(|name| !name.starts_with("bit)"))?,
        };
        let ends = |letter: char| !letter.is_ascii_alphanumeric() && letter != '_';
        let name = |text: &'a str| text.trim_start_matches('[').split(ends).next();
        let column = name(column)?;
        // An inner statement asks, and the outer one can give the answer another name.
        let renamed = sql.split_once(&format!(".{column} AS ")).and_then(|(_, after)| name(after));
        Some((right, renamed.unwrap_or(column)))
    })
}

/// What comes before the parenthesis that closes the one before the text.
fn inside(text: &str) -> &str {
    let mut open = 1;
    let closes = |letter: char| {
        open += i32::from(letter == '(') - i32::from(letter == ')');
        open == 0
    };
    text.split(closes).next().unwrap_or(text)
}

/// The role that a pool asks for.
const ROLE: Permission = Permission::Role(View::State);

/// The columns that say whether the login may see the state of the server. A statement can keep the answer in a variable first.
fn asked_role(sql: &str) -> impl Iterator<Item = &str> {
    sql.match_indices(SERVER_STATE).filter_map(|(at, _)| {
        let after = &sql[at + SERVER_STATE.len()..];
        let named = match sql[..at].strip_suffix(" bit=").and_then(|before| before.rsplit('@').next()) {
            Some(variable) => after.split_once(&format!("@{variable} AS "))?.1,
            None => after.split_once(" AS ")?.1,
        };
        named.split(|letter: char| !letter.is_ascii_alphanumeric() && letter != '_').next()
    })
}

/// A statement as a server got it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sent {
    pub sql: String,
    pub parameters: Vec<SqlParameter>,
    /// How many rows the read takes, for each result that it expects.
    pub row_limits: Vec<usize>,
}

/// What a server was asked, and whether it kept something from the login.
#[derive(Default)]
pub struct Asked {
    pub sent: Vec<Sent>,
    pub withheld: bool,
    /// What the read asked of it that a pool shows only to a role, beside the start of the server.
    pub closed: BTreeSet<&'static str>,
    /// Each statement with its texts.
    questions: Vec<String>,
}

/// Where the poll looked that saw the request of a question. A question looks in the same place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolledIn {
    Database,
    Server,
}

/// Why nobody can write to a database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnlyRead {
    /// Its server has a copy of the primary's database. The catalog is the primary's, too.
    IsACopy,
    /// Somebody set it to read-only.
    IsSetSo,
    /// It shows another database of its own server as it was. Its server still has the only one that can be written.
    IsASnapshot,
}

/// One server that answers a read, with the subject that it proves.
#[derive(Clone)]
pub struct Recorded {
    pub product: Product,
    pub subject: CollectionSubject,
    pub polled: PolledIn,
    proofs: Vec<Answer>,
    answers: Vec<Answer>,
    parts: &'static [PartWithRights],
    columns: RealColumns,
}

/// What a real server answers to each statement that asks which views and columns it has.
pub type RealColumns = BTreeMap<String, Vec<NativeRow>>;

/// Where the server lists the columns of its own views.
const COLUMNS: [&str; 2] = ["sys.all_columns", "sys.system_columns"];

/// The statement and its texts. Both can say what a read wants.
fn question(sql: &str, parameters: &[SqlParameter]) -> String {
    let texts = parameters.iter().filter_map(|parameter| match parameter {
        SqlParameter::Text(text) => Some(text.as_str()),
        _ => None,
    });
    [sql].into_iter().chain(texts).collect::<Vec<_>>().join("\n")
}

/// Whether the statement asks which views and columns the server has.
pub fn asks_for_columns(sql: &str) -> bool {
    asks_for_nothing_else(sql) || flags(sql).next().is_some()
}

/// The answers of Query Store that say more than yes or no: also that the login may not see it.
const MORE_THAN_A_FLAG: [&str; 2] = ["page_server_read_availability", "variants"];

/// Then the whole answer is about the server.
fn asks_for_nothing_else(sql: &str) -> bool {
    // A list of names isn't a view. What the statement joins to it is.
    fn view(from: &str) -> Option<&str> {
        if from.starts_with("(VALUES ") { Some(from.split_once("JOIN ")?.1) } else { Some(from) }
    }
    let views = sql.split("FROM ").skip(1).filter(|view| !view.starts_with("(SELECT "));
    let mut views = views.filter_map(view).peekable();
    views.peek().is_some() && views.all(|view| COLUMNS.iter().any(|columns| view.starts_with(columns)))
}

/// The columns of the answer that say whether the server has a view or a column. The others are about the login or the
/// database.
fn flags(sql: &str) -> impl Iterator<Item = &str> {
    let more = MORE_THAN_A_FLAG.into_iter().filter(move |name| sql.contains(&format!(" ELSE 2 END AS {name},")));
    let flags = sql.split("CASE WHEN ").skip(1).filter_map(|flag| {
        let ends = [" THEN 1 ELSE 0 END AS ", " THEN 0 ELSE 1 END AS ", " THEN 1 END) AS "];
        let (question, name) = ends.iter().find_map(|end| flag.split_once(end))?;
        // One that counts the names asks the list of columns for all of its flags at once.
        let is_about_the_server = COLUMNS.iter().any(|columns| question.contains(columns))
            || question.contains("OBJECT_ID(N'sys.")
            || question.starts_with("c.name=N'");
        let name = name.split(|letter: char| !letter.is_ascii_alphanumeric() && letter != '_').next()?;
        (is_about_the_server && !question.contains("HAS_PERMS_BY_NAME(")).then_some(name)
    });
    flags.chain(more)
}

impl Recorded {
    /// Each server that the read admits, with each of its recordings.
    pub fn of(read: &CaptureRead) -> Vec<Self> {
        Self::as_tried(read, Tried::of(read))
    }

    /// The same for a read that the table doesn't have.
    pub(crate) fn as_tried(read: &CaptureRead, tried: &Tried) -> Vec<Self> {
        let servers = Self::on_each(read, tried, Product::of_recording);
        assert!(!servers.is_empty(), "no recording of {} is about a server that it admits", read.id);
        servers
    }

    /// The SQL Server of this release, with each recording that isn't about another one. Nobody, if the read never asks a
    /// SQL Server of its own.
    pub fn of_release(read: &CaptureRead, major: i64) -> Vec<Self> {
        let release = Product::of_release(major);
        Self::on_each(read, Tried::of(read), |product, recording| {
            let is_about_it = recorded_version(recording).is_none_or(|recorded| recorded == major);
            (product == Product::SqlServer && is_about_it).then_some(release)
        })
    }

    fn on_each(read: &CaptureRead, tried: &Tried, plays: impl Fn(Product, &Answers) -> Option<Product>) -> Vec<Self> {
        let recordings = (tried.recordings)();
        assert!(!recordings.is_empty(), "{} has no recording", read.id);
        let (recordings, plays) = (&recordings, &plays);
        let servers = admitted(read).into_iter().flat_map(|(product, subject)| {
            recordings.iter().flat_map(move |recording| {
                let Some(played) = plays(product, recording) else { return Vec::new() };
                let mut polls = vec![(subject.clone(), PolledIn::Database)];
                polls.retain(|_| !polled_a_server(recording));
                let of_a_server = read.subjects.contains(&RecipeSubject::Shared(SharedResourceKind::Instance));
                // Some reads answer about a server only what a request that a poll found leads to.
                let is_asked = has_a_poll(recording)
                    || subject == CollectionSubject::Database && read.plain_subject.admits(&instance_subject());
                if of_a_server && is_asked && SERVERS.contains(&product) {
                    polls.push((instance_subject(), PolledIn::Server));
                }
                let server = |(subject, polled)| {
                    let row = |row: &NativeRow| where_polled(polled, on(played, row));
                    let answer = |(parts, rows): &Answer| (*parts, rows.iter().map(row).collect());
                    Self {
                        product: played,
                        subject,
                        polled,
                        proofs: proofs(played),
                        answers: recording.iter().map(answer).collect(),
                        parts: tried.parts,
                        columns: RealColumns::new(),
                    }
                };
                polls.into_iter().map(server).collect()
            })
        });
        servers.collect()
    }

    /// The same server with the views and columns of a real one. So the texts that depend on them are the ones that the real
    /// one gets.
    pub fn with_columns(mut self, columns: &RealColumns) -> Self {
        self.columns.clone_from(columns);
        self
    }

    /// The same server when its database only can be read. It says so in all of its answers, and nothing else is different.
    pub fn read_only(&self, why: OnlyRead) -> Self {
        self.saying(|name, value| {
            let is_writable =
                name.ends_with("updateability") && matches!(value, Val::Text(text) if text == "READ_WRITE");
            let is_set = name == "is_read_only" && why != OnlyRead::IsACopy
                || name == "database_is_snapshot" && why == OnlyRead::IsASnapshot;
            // The samples of its load say what it was. One that somebody set to read-only is still the primary.
            let is_no_primary = name == "replica_role" && *value == Val::Int(0) && why == OnlyRead::IsACopy;
            if is_writable {
                Some(Val::Text("READ_ONLY".into()))
            } else if is_set {
                Some(Val::Bool(true))
            } else {
                is_no_primary.then_some(Val::Int(1))
            }
        })
    }

    /// The same database in Azure on a tier whose copies have no ID. All that are only read have the same name there.
    pub fn without_replica_id(&self) -> Self {
        self.saying(|name, value| match (name, value) {
            ("replica_id", Val::Text(_)) => Some(Val::Null),
            ("database_edition", Val::Text(tier)) if tier == "Hyperscale" => Some(Val::Text("BusinessCritical".into())),
            _ => None,
        })
    }

    /// The same server with another value wherever `other` has one.
    fn saying(&self, other: impl Fn(&str, &Val) -> Option<Val>) -> Self {
        let there =
            |(name, value): (&str, &Val)| (name.to_owned(), other(name, value).unwrap_or_else(|| value.clone()));
        let row = |row: &NativeRow| NativeRow::new(row.columns().map(there));
        let all =
            |answers: &[Answer]| answers.iter().map(|(parts, rows)| (*parts, rows.iter().map(row).collect())).collect();
        Self { proofs: all(&self.proofs), answers: all(&self.answers), ..self.clone() }
    }

    /// Each part of what the read declares for this product, which a login can lack alone.
    pub fn rights(&self, read: &CaptureRead) -> Vec<Lacks> {
        let right = self.product.right(read.rights);
        assert!(right.is_some() || read.rights.is_empty(), "{} declares no right for {:?}", read.id, self.product);
        let mut lacks = Vec::new();
        for right in right.into_iter().flat_map(Right::all) {
            // The catalog refuses nothing, so the proof doesn't notice it.
            if right != Lacks::DEFINITION {
                lacks.push(Lacks { right, needed: Needed::ByTheProof, has: vec![] });
            }
            lacks.push(Lacks { right, needed: Needed::ByTheRead, has: vec![] });
        }
        let mut parts = BTreeMap::<_, Vec<_>>::new();
        for part in self.parts {
            for right in self.product.right(part.rights).into_iter().flat_map(Right::all) {
                parts.entry(right).or_default().push(part);
            }
        }
        if self.is_a_database_in_a_pool() {
            // Without any role the login misses all of these together.
            let of_a_role = parts.extract_if(.., |right, _| matches!(right, Permission::Role(_)));
            let parts = of_a_role.flat_map(|(_, parts)| parts).collect();
            let for_all = right.is_some_and(|right| right.all().any(|one| one == ROLE));
            lacks.push(Lacks { right: ROLE, needed: Needed::InAPool { parts, for_all }, has: vec![] });
        }
        lacks.extend(parts.into_iter().map(|(right, parts)| Lacks {
            right,
            needed: Needed::ByParts(parts),
            has: vec![],
        }));
        lacks
    }

    /// A login of Azure SQL Database that sees everything but the start of the server.
    pub fn without_the_start(&self) -> Option<Lacks> {
        let hides_it = self.product.platforms().contains(&Platform::Azure);
        hides_it.then(|| Lacks { right: ROLE, needed: Needed::ForTheStart, has: vec![] })
    }

    pub fn is_a_database_in_a_pool(&self) -> bool {
        self.product == Product::ElasticPool && self.subject == CollectionSubject::Database
    }

    /// What the read declares for a login of a pool, for all of its answer and for its parts.
    pub fn declared_in_a_pool(&self, read: &CaptureRead) -> Vec<Permission> {
        let declared = self.parts.iter().map(|part| part.rights).chain([read.rights]).flat_map(Rights::each);
        declared.filter(|right| right.on.contains(&Platform::ElasticPool)).flat_map(Right::all).collect()
    }

    /// Each right that a statement asks for, although the read declares it neither for all of its answer nor for a part.
    pub fn undeclared(&self, read: &CaptureRead, sent: &[Sent]) -> Vec<Lacks> {
        let has: Vec<_> = self.rights(read).into_iter().map(|lacks| lacks.right).collect();
        let asked = sent.iter().flat_map(|sent| asked_rights(&sent.sql)).map(|(right, _)| asked_for(right));
        let asked: BTreeSet<_> = asked.filter(|right| !STATE.contains(right) && !has.contains(right)).collect();
        let lacks = |right| Lacks { right, needed: Needed::ByParts(vec![]), has: has.clone() };
        asked.into_iter().map(lacks).collect()
    }

    /// In which state of this database the IDs of its queries count. The collector knows it from their history.
    pub fn query_ids(&self) -> QueryIdGeneration {
        let is_database = |(parts, _): &&Answer| parts.iter().any(|part| part.contains("AS catalog_database_id"));
        let (_, rows) = self.proofs.iter().find(is_database).unwrap();
        let identity = IdentityDetail::for_native_edition(self.product.edition());
        let context = local_source::decode(&rows[0], HOST, PORT, identity, None, None).unwrap();
        query_id_generation(&context).unwrap()
    }

    /// What a scan asks first: which server this is.
    pub fn probed(&self) -> NativeRow {
        let major = self.product.major().to_string();
        let probed = identity(Some(&major), &format!("{major}.0"), self.product.edition());
        replace(&probed, &[("database_name", Val::Text(NAME.into()))])
    }

    /// Whether this read or the proof of its owner asks this. A whole scan asks for much more.
    pub fn is_asked(&self, sql: &str, parameters: &[SqlParameter]) -> bool {
        let asked = question(sql, parameters);
        let fits = |(parts, _): &Answer| !parts.is_empty() && parts.iter().all(|part| asked.contains(part));
        self.answers.iter().chain(&self.proofs).any(fits)
    }

    /// What the server says to one statement, whose results may have so many rows. A login can lack a right.
    pub fn answer(
        &self,
        asked: &mut Asked,
        lacks: Option<&Lacks>,
        sql: &str,
        parameters: &[SqlParameter],
        limits: &[usize],
    ) -> Result<Vec<Vec<NativeRow>>, ReadError> {
        let question = question(sql, parameters);
        let real = self.columns.get(sql);
        let (proof, mut results) = match real.filter(|_| asks_for_nothing_else(sql)) {
            Some(columns) => (false, vec![columns.clone()]),
            None => self.results(&question, limits.len(), &asked.questions),
        };
        if sql.contains(LISTS_ITS_IDS) {
            results.iter_mut().for_each(|rows| rows.retain(|row| is_listed(row, parameters)));
        }
        asked.sent.push(Sent { sql: sql.to_owned(), parameters: parameters.to_vec(), row_limits: limits.to_vec() });
        if !proof && lacks.is_some_and(|lacks| matches!(lacks.needed, Needed::InAPool { .. })) {
            let elastic_pool::Closed { ends, costs } =
                elastic_pool::closed(&statement_texts::that_runs(sql, &question));
            asked.closed.extend(ends.into_iter().chain(costs));
        }
        let refused = results.iter().any(|rows| is_refusal(rows));
        let failed = results.iter().find_map(|rows| failure(rows));
        let withheld = lacks.filter(|_| !refused && failed.is_none()).and_then(|lacks| {
            let recorded = self.without_right(&question, lacks.right.name()).filter(|_| !proof);
            // An answer that names the right says itself where the server withholds something.
            if let Some((_, rows)) = recorded.filter(|(parts, _)| parts.contains(&lacks.right.name())) {
                return Some(Ok(vec![rows.clone()]));
            }
            let answer = lacks.answer(sql, proof, &results)?;
            Some(recorded.filter(|_| lacks.is_expected(sql)).map_or(answer, |(_, rows)| Ok(vec![rows.clone()])))
        });
        asked.questions.push(question);
        if refused {
            return Err(refusal(ErrorCode::PermissionDenied, 300));
        }
        if let Some(number) = failed {
            return Err(refusal(ErrorCode::QueryFailed, number));
        }
        asked.withheld |= withheld.is_some();
        let mut answer = withheld.unwrap_or(Ok(results));
        // Whatever the login may see, the server has only the columns that it has.
        if let (Some([real]), Ok(results)) = (real.map(Vec::as_slice), &mut answer) {
            let flags: Vec<_> = flags(sql).filter_map(|flag| Some((flag, real.get(flag)?.clone()))).collect();
            results.iter_mut().flatten().for_each(|row| *row = replace(row, &flags));
        }
        answer
    }

    /// The first answer that fits, or as many of them as a batch has results. The proofs come after what the read recorded,
    /// and an answer without parts is for what no other one fits. It also says whether the statement only proves the owner.
    fn results(&self, asked: &str, count: usize, before: &[String]) -> (bool, Vec<Vec<NativeRow>>) {
        let fits = |(parts, _): &&Answer| !parts.is_empty() && parts.iter().all(|part| asked.contains(part));
        let mut named = Vec::<&Answer>::new();
        for answer in self.answers.iter().filter(fits) {
            // One that says less about the same question is for a statement without the rest.
            if !named.iter().any(|(parts, _)| answer.0.iter().all(|part| parts.contains(part))) {
                named.push(self.in_turn(answer, before));
            }
        }
        // A recording can be of another copy than the usual one. It proves itself with the same statement.
        let is_proof = asked.contains(WHO_ANSWERS);
        let named = named.into_iter().map(|answer| (is_proof, answer));
        let proofs = self.proofs.iter().filter(fits).map(|answer| (true, answer));
        let other = self.answers.iter().filter(|(parts, _)| parts.is_empty()).map(|answer| (false, answer));
        let mut found: Vec<_> = named.chain(proofs).chain(other).take(count).collect();
        assert_eq!(found.len(), count, "the recording has no answer for:\n{asked}");
        // A batch that proves the owner and asks something has its results in the order of its text.
        if found.iter().any(|(proof, _)| *proof) {
            found.sort_by_key(|(_, (parts, _))| parts.iter().filter_map(|part| asked.find(part)).min());
        }
        (found.iter().all(|(proof, _)| *proof), found.into_iter().map(|(_, (_, rows))| rows.clone()).collect())
    }

    /// What the recording has for a login that lacks the right.
    fn without_right(&self, asked: &str, right: &str) -> Option<&Answer> {
        let fits = |rest: &[&str]| rest.iter().all(|part| *part == right || asked.contains(part));
        let is_it =
            |parts: &[&str]| parts.split_first().is_some_and(|(first, rest)| *first == WITHOUT_RIGHT && fits(rest));
        self.answers.iter().find(|(parts, _)| is_it(parts))
    }

    /// Of the answers with the same parts, the first statement gets the first one, and the last one stays.
    fn in_turn<'a>(&'a self, (parts, _): &Answer, before: &[String]) -> &'a Answer {
        let turn = before.iter().filter(|asked| parts.iter().all(|part| asked.contains(part))).count();
        self.answers.iter().filter(|(others, _)| others == parts).take(turn + 1).last().unwrap()
    }

    /// What the request asks for. A recorded server with several pages has only a few rows for each.
    pub fn page_rows(&self) -> Option<u32> {
        self.answers.iter().any(|(parts, _)| *parts == [ONE_ROW_A_PAGE]).then_some(1)
    }

    /// Whether the recording begins with a poll, so that a question can be about a request that it saw.
    pub fn has_a_poll(&self) -> bool {
        has_a_poll(&self.answers)
    }

    /// Whether the server said this text in the recording.
    pub fn said(&self, text: &str) -> bool {
        self.answers.iter().any(|(_, rows)| format!("{rows:?}").contains(text))
    }

    /// Everything that the server said in the recording, one value a line.
    pub fn everything_said(&self) -> String {
        let rows = self.answers.iter().flat_map(|(_, rows)| rows);
        rows.flat_map(|row| row.columns().filter_map(|(name, _)| row.str(name))).collect::<Vec<_>>().join("\n")
    }
}

fn has_a_poll(answers: &[Answer]) -> bool {
    answers.iter().any(|(parts, _)| parts.first().is_some_and(|part| asks_who_is_there(part)))
}

/// Whether the poll was one of a whole server, so that the recording leads to no question about a database.
fn polled_a_server(answers: &[Answer]) -> bool {
    let mut polled = answers.iter().filter(|(parts, _)| parts.first() == Some(&SHOWS_THEM)).flat_map(|(_, rows)| rows);
    polled.any(|row| row.get("scope_basis") == Some(&Val::Int(6)))
}

/// In an answer about a whole server every request belongs to it, whatever its database.
fn where_polled(polled: PolledIn, row: NativeRow) -> NativeRow {
    match (polled, row.get("scope_basis")) {
        (PolledIn::Server, Some(Val::Int(1 | 5))) => replace(&row, &[("scope_basis", Val::Int(6))]),
        _ => row,
    }
}

/// Such a statement gets only the rows of the IDs that it lists.
const LISTS_ITS_IDS: &str = ") ids(id)";

fn is_listed(row: &NativeRow, parameters: &[SqlParameter]) -> bool {
    let id = integer(row, "id").unwrap();
    parameters.iter().any(|parameter| matches!(parameter, SqlParameter::Integer(listed) if *listed == id))
}

fn admitted(read: &CaptureRead) -> Vec<(Product, CollectionSubject)> {
    // Only a server without a database of its own is asked as an instance. The statements are the same for both.
    let of_database = read.subjects.iter().any(|subject| subject.is_database());
    let subject = if of_database { CollectionSubject::Database } else { instance_subject() };
    let on = |products: &[Product]| products.iter().map(|&product| (product, subject.clone())).collect();
    let mut servers: Vec<_> = match read.sql.admission {
        Admission::Endpoint(_) => on(&[Product::SqlServer]),
        Admission::Azure(_) => on(&[Product::AzureDatabase]),
        Admission::EndpointOrAzure(_) => on(&[
            Product::SqlServer,
            Product::ManagedInstance,
            Product::AzureDatabase,
            Product::Hyperscale,
            Product::HyperscaleWithoutPageReads,
            Product::HiddenTier,
        ]),
        Admission::State(owners) => owners.iter().flat_map(|owner| of_owner(*owner, read.subjects)).collect(),
    };
    // Every database can be in a pool, which refuses more than a database of its own.
    let pooled = (Product::ElasticPool, CollectionSubject::Database);
    if servers.contains(&(Product::AzureDatabase, CollectionSubject::Database)) && !servers.contains(&pooled) {
        servers.push(pooled);
    }
    servers.retain(|(product, _)| read.editions.is_empty() || read.editions.contains(&product.edition()));
    assert!(!servers.is_empty(), "{} admits no server", read.id);
    servers
}

/// They have more than one database and can be asked as a whole.
const SERVERS: [Product; 2] = [Product::SqlServer, Product::ManagedInstance];

fn of_owner(owner: Owner, subjects: &[RecipeSubject]) -> Vec<(Product, CollectionSubject)> {
    match owner {
        Owner::InstanceEpoch if subjects.contains(&RecipeSubject::Shared(SharedResourceKind::Instance)) => {
            SERVERS.map(|product| (product, instance_subject())).into()
        }
        Owner::LocalDatabase | Owner::LocalDatabaseAndLogRates | Owner::InstanceEpoch => {
            SERVERS.map(|product| (product, CollectionSubject::Database)).into()
        }
        Owner::Instance => SERVERS.map(|product| (product, instance_subject())).into(),
        Owner::AzureDatabase
        | Owner::AzureIdentity
        | Owner::AzureHistory
        | Owner::AzureEndpoint
        | Owner::AzureDatabaseAndLogRates => vec![(Product::AzureDatabase, CollectionSubject::Database)],
        Owner::Pool | Owner::PoolHistory | Owner::CurrentPool | Owner::PoolProcess => {
            vec![(Product::ElasticPool, pool_subject())]
        }
        Owner::PoolMember => vec![(Product::ElasticPool, CollectionSubject::Database)],
    }
}

fn shared(kind: SharedResourceKind, namespace: NativeIdentity, native: NativeIdentity) -> CollectionSubject {
    let engine = crate::ID;
    CollectionSubject::Shared { resource: SharedResourceIdentity { engine, kind, namespace, native } }
}

fn instance_subject() -> CollectionSubject {
    let machine = NativeIdentity::new("fixture-machine").qualified("kind", "sql-server-network-machine");
    let instance = NativeIdentity::new("fixture-machine\\NATIVE").qualified("kind", "sql-server-instance");
    shared(SharedResourceKind::Instance, machine, instance)
}

fn pool_subject() -> CollectionSubject {
    let server = NativeIdentity::new("fixture-server").qualified("kind", "azure-sql-logical-server");
    shared(SharedResourceKind::Pool, server, NativeIdentity::new("fixture-pool"))
}

/// The database, and what some reads ask with it.
fn database(edition: i64) -> NativeRow {
    let database = local(edition, AT);
    let allowed = ["page_info_available", "page_permission", "task_space_permission"].map(|name| (name, Val::Int(1)));
    NativeRow::new(database.columns().map(|(name, value)| (name, value.clone())).chain(allowed))
}

const WHO_ANSWERS: &str = "AS catalog_database_id,sd.name AS catalog_database_name";

/// What proves the server, the database or the pool, its clock and the load. Every read asks for them in the same way,
/// and all at one time.
fn proofs(product: Product) -> Vec<Answer> {
    let at_the_proof = |row: &NativeRow| vec![on(product, row)];
    let clock = NativeRow::of(&[("observed_at", Val::Null), ("metadata_visibility", Val::Int(1))]);
    let server = if product.edition() == 5 { azure_metadata() } else { metadata() };
    let edition = ("edition", Val::Int(product.edition()));
    vec![
        (&[AUTHORITY_CHECKS[0]], at_the_proof(&server)),
        (&[AUTHORITY_CHECKS[1]], vec![epoch(100)]),
        (&[WHO_ANSWERS], at_the_proof(&database(product.edition()))),
        (&["sys.dm_db_resource_stats"], vec![pressure(false)]),
        (&["sys.dm_elastic_pool_resource_stats"], vec![pool_pressure(AT)]),
        (&["scheduler_population_rows"], at_the_proof(&instance_pressure_row())),
        (&["AS pool_name,\n g.cpu_limit"], at_the_proof(&current_member(AT))),
        (&["AS local_process_id"], vec![process_start(true)]),
        (
            &["AS configured_log_observed_at FROM sys.dm_user_db_resource_governance"],
            vec![with_log_limits(&azure_authority())],
        ),
        (
            &["sys.dm_user_db_resource_governance WHERE database_id=DB_ID() AND database_name=DB_NAME()"],
            vec![azure_authority()],
        ),
        (&[MEMBERS], members().iter().map(|member| on(product, member)).collect()),
        (&[CLOCK], at_the_proof(&clock)),
        (
            &["AS configured_log_rate_capability FROM"],
            vec![NativeRow::of(&[edition.clone(), ("configured_log_rate_capability", Val::Int(1))])],
        ),
        (&[EDITION], vec![NativeRow::of(&[edition])]),
    ]
}

/// The same database with what limits its log.
fn with_log_limits(database: &NativeRow) -> NativeRow {
    let limits = [
        ("configured_log_database_id", Val::Int(RECORDED_DATABASE)),
        ("configured_log_group_id", Val::Int(12)),
        ("configured_log_workload_group", Val::Int(9_007_199_254_740_993)),
        ("configured_log_resource_pool", Val::Int(0)),
        ("configured_log_instance", Val::Null),
        // They come with the first question of a read, before a copy says which one it is.
        ("configured_log_observed_at", Val::Text("2020-01-01T05:59:59Z".into())),
    ];
    NativeRow::new(database.columns().map(|(name, value)| (name, value.clone())).chain(limits))
}

/// A recorded row as this server has it: with the number and the names of its database, its own release and its clock.
fn on(product: Product, row: &NativeRow) -> NativeRow {
    let mut here: Vec<_> = row.columns().map(|(name, value)| (name, value_on(product, name, value))).collect();
    let has = |column: &str| row.columns().any(|(name, _)| name == column);
    // Every row about a request says which server and database it's from.
    if has("database_wide") {
        if !has(PAGE_SERVERS) {
            here.push((PAGE_SERVERS, Val::Int(product.page_server_reads())));
        }
        if product.edition() != 5 {
            here.retain(|(name, _)| *name != "replica_id");
            here.push(("replica_id", Val::Null));
        }
    }
    NativeRow::new(here)
}

const PAGE_SERVERS: &str = "request_page_server_read_capability";
/// What every recorded server calls its database.
pub const NAME: &str = "shop";
/// Every server has these too.
const SYSTEM: [&str; 4] = ["master", "model", "msdb", "tempdb"];

fn value_on(product: Product, column: &str, recorded: &Val) -> Val {
    match column {
        "edition" | "engine_edition" => Val::Int(product.edition()),
        "major" if matches!(recorded, Val::Int(_)) => Val::Int(product.major()),
        "major" => Val::Text(product.major().to_string()),
        "observed_at" | "counter_observed_at" | "profiles_observed_from" => Val::Text(AT.into()),
        PAGE_SERVERS => Val::Int(product.page_server_reads()),
        // Azure names the database in several answers, and all of them are about the same one.
        "incarnation" | "logical_database_guid" if matches!(recorded, Val::Text(_)) => Val::Text(DATABASE.into()),
        "physical_incarnation" | "physical_database_guid" if matches!(recorded, Val::Text(_)) => {
            Val::Text(PHYSICAL.into())
        }
        "database_name" | "catalog_database_name"
            if product.edition() == 5 && matches!(recorded, Val::Text(name) if !SYSTEM.contains(&name.as_str())) =>
        {
            Val::Text(NAME.into())
        }
        // The rows of the catalog come from a database with another number.
        "database_id" if *recorded == Val::Int(5) => Val::Int(RECORDED_DATABASE),
        _ => recorded.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activity::reads::{
        held::{fixture::metadata as metadata_of_session, page_targets::shared_tempdb::fixture::on_a_server},
        roster::fixture::poll,
    };

    /// Such a request can be in any database, so nobody can ask about it in this one.
    #[test]
    fn a_poll_of_a_whole_server_is_known_by_its_requests() {
        let request = metadata_of_session(42);
        assert!(!polled_a_server(&poll(vec![request.clone()])));
        assert!(polled_a_server(&poll(vec![request.clone(), on_a_server(&request)])));
    }
}
