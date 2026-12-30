//! Servers that answer a read as its declaration recorded it. So a new read needs no script of its own.
use crate::{
    MssqlProvider,
    read::{ReadError, integer, scripted},
    value::{Rec, Val},
};
use culprit_model::{ErrorCode, NativeIdentity, SharedResourceIdentity, SharedResourceKind, error::DeclaredRight};
use culprit_mssql_knowledge::{
    activity::reads::{
        IdentityDetail, held::database_context::fixture::epoch_fields, roster::fixture::asks_who_is_there,
        visibility::SERVER_STATE,
    },
    backup_history::fixture::{azure_authority, local},
    capture_recipes::CaptureRead,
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
        Answers, Hidden, ONE_ROW_A_PAGE, PartWithRights, RECORDED_DATABASE, Tried, WITHOUT_RIGHT, is_refusal,
        recorded_version,
    },
    resources::reads::history::{
        fixture::instance_pressure_row,
        pool::{
            fixture::{current_member, members, process_start},
            native::MEMBERS,
        },
    },
    rights,
    row::replace,
    safety::{Admission, Owner},
    session::{CLOCK, scripted::refusal},
    sql_parameter::SqlParameter,
};
use culprit_protocol::{CollectionSubject, QueryIdGeneration, recipes::RecipeSubject};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};

const HOST: &str = "fixture.invalid";
const PORT: u16 = 1433;

/// A server of each product that a read can admit. Its other editions answer like the first one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Product {
    SqlServer,
    /// The oldest and the newest one. Only a recording that says so is played on them.
    SqlServer2012,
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

impl Product {
    const fn edition(self) -> i64 {
        match self {
            Self::SqlServer | Self::SqlServer2012 | Self::SqlServer2025 => 3,
            Self::AzureDatabase
            | Self::Hyperscale
            | Self::HyperscaleWithoutPageReads
            | Self::HiddenTier
            | Self::ElasticPool => 5,
            Self::ManagedInstance => 8,
        }
    }

    /// Its answer to [`page_server_reads::CAPABILITY`](culprit_mssql_knowledge::activity::reads::page_server_reads).
    const fn page_server_reads(self) -> i64 {
        match self {
            Self::SqlServer
            | Self::SqlServer2012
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
            Self::SqlServer2012 => 11,
            Self::SqlServer2025 => 17,
            _ => 12,
        }
    }

    /// The server that a recording is about. None if it is about another one than this.
    fn of_recording(self, recording: &Answers) -> Option<Self> {
        let Some(major) = recorded_version(recording) else { return Some(self) };
        let versions = [Self::SqlServer2012, Self::SqlServer, Self::SqlServer2025];
        let version = versions.into_iter().find(|version| version.major() == major);
        let version = version.unwrap_or_else(|| panic!("no server has the version {major}"));
        (self == Self::SqlServer).then_some(version)
    }

    /// The one whose rights are declared. SQL Server has called them the same since 2022.
    pub fn with_the_same_rights(self) -> Self {
        if self == Self::SqlServer2025 { Self::SqlServer } else { self }
    }

    /// What the declared rights call it, the most exact name first.
    const fn names(self) -> &'static [&'static str] {
        match self {
            Self::SqlServer | Self::SqlServer2025 => &[rights::SINCE_2022],
            Self::SqlServer2012 => &[rights::BEFORE_2022],
            Self::ManagedInstance => &[rights::MANAGED_INSTANCE],
            Self::AzureDatabase | Self::Hyperscale | Self::HyperscaleWithoutPageReads | Self::HiddenTier => {
                &[rights::AZURE]
            }
            Self::ElasticPool => &[rights::ELASTIC_POOL, rights::AZURE],
        }
    }

    /// The declared one of this product.
    fn right(self, rights: &'static [DeclaredRight]) -> Option<&'static str> {
        let named = |name| rights.iter().find(|right| right.on.contains(name));
        let right = self.names().iter().find_map(named).or_else(|| rights.iter().find(|right| right.on.is_empty()));
        right.map(|right| right.right)
    }
}

/// The parts of a statement, and the rows that it gets.
type Answer = (&'static [&'static str], Vec<Rec>);

/// A right that the login of a server doesn't have.
#[derive(Clone, Debug)]
pub struct Lacks {
    pub right: String,
    pub needed: Needed,
    /// The rights that this login surely has. Some statements accept one of them instead.
    pub has: Vec<String>,
}

/// What a login can't have without a right.
#[derive(Clone, Debug)]
pub enum Needed {
    /// Even the proof of the owner and the look at the load. Many of them can be read with less than the read itself needs.
    ByTheProof,
    ByTheRead,
    /// Only these parts of the answer, because a login lacks a right for all of them. The server refuses nothing.
    ByParts(Vec<&'static PartWithRights>),
}

impl Lacks {
    pub const DEFINITION: &'static str = rights::EVERY_OBJECT;

    /// What the server says instead. `None` if the login needs no such right for this statement.
    fn answer(&self, sql: &str, proof: bool, results: &[Vec<Rec>]) -> Option<Result<Vec<Vec<Rec>>, ReadError>> {
        let in_the_code = |name: &str| sql.split('\'').step_by(2).any(|code| mentions(code, name));
        // A name alone in quotes is only a question about it. In a longer text it's part of a statement that the server builds.
        let in_a_text =
            |name: &str| sql.split('\'').skip(1).step_by(2).any(|text| mentions(text, name) && text.contains(' '));
        let reads = |name: &str| in_the_code(name) || in_a_text(name);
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
            // The right to read a table ends with its name. A statement that the server builds can ask for it before.
            let (kept_from, number) =
                if self.is_state() { ("sys.dm_", 300) } else { (self.right.rsplit(' ').next().unwrap(), 229) };
            let asks = || asked_rights(sql).any(|(right, _)| self.is(right));
            // Without the right to every name the server leaves rows out and refuses nothing.
            let refuses = !self.right.starts_with("VIEW ANY ");
            if refuses && (in_the_code(kept_from) || in_a_text(kept_from) && !asks()) {
                return Some(Err(refusal(ErrorCode::PermissionDenied, number)));
            }
        }
        // The catalog refuses nothing. It leaves out what the login may not see, unless the statement asks for the right.
        let columns: Vec<_> =
            asked_rights(sql).filter(|(right, _)| self.is(right)).map(|(_, column)| (column, Val::Int(0))).collect();
        let without = |rows: &Vec<Rec>| rows.iter().map(|row| replace(row, &columns)).collect();
        (!columns.is_empty()).then(|| Ok(results.iter().map(without).collect()))
    }

    /// The same rows without the parts. `None` if this statement has nothing of them.
    fn without(&self, hides: &[&Hidden], sql: &str, rows: &[Rec]) -> Option<Vec<Rec>> {
        let no = |(right, column): &(&str, &str)| *right == self.right && !self.has_another(sql, column);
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
        let is_shown = |row: &Rec| {
            row.columns()
                .any(|(name, value)| columns.iter().any(|(hidden, without)| *hidden == name && without != value))
        };
        let is_withheld = kept.len() < rows.len() || kept.iter().any(|row| is_shown(row));
        is_withheld.then(|| kept.into_iter().map(|row| replace(row, &columns)).collect())
    }

    /// Whether the login has another right that answers the same question of the statement.
    fn has_another(&self, sql: &str, column: &str) -> bool {
        let is_it = |(right, answers): (&str, &str)| answers == column && self.has.iter().any(|has| has == right);
        sql.contains(" OR HAS_PERMS_BY_NAME(") && asked_rights(sql).any(is_it)
    }

    /// Whether a statement that asks for this right asks for the missing one.
    fn is(&self, right: &str) -> bool {
        right == self.right || self.is_state() && STATE.contains(&right)
    }

    fn is_state(&self) -> bool {
        self.right.contains("STATE") || self.right.starts_with("##MS_")
    }

    /// Whether the statement goes on without the right, because it looks for it first or catches the refusal.
    fn is_expected(&self, sql: &str) -> bool {
        self.right != Self::DEFINITION
            && (sql.contains("BEGIN CATCH") || asked_rights(sql).any(|(right, _)| self.is(right)))
    }
}

/// The rights to see a state have several names for the same thing, and the server refuses a read without them.
const STATE: [&str; 4] =
    ["VIEW SERVER STATE", "VIEW SERVER PERFORMANCE STATE", "VIEW DATABASE STATE", "VIEW DATABASE PERFORMANCE STATE"];

/// Whether the text has this name, or a longer one if it ends with `_`. So `sysjobs` isn't in `sysjobsteps`.
fn mentions(text: &str, name: &str) -> bool {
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
const ROLE: &str = "##MS_ServerStateReader##";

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

/// What a server was asked, and whether it kept something from the login.
#[derive(Default)]
pub struct Asked {
    pub sent: Vec<String>,
    pub withheld: bool,
}

/// One server that answers a read, with the subject that it proves.
#[derive(Clone)]
pub struct Recorded {
    pub product: Product,
    pub subject: CollectionSubject,
    proofs: Vec<Answer>,
    answers: Vec<Answer>,
    parts: &'static [PartWithRights],
}

impl Recorded {
    /// Each server that the read admits, with each of its recordings.
    pub fn of(read: &CaptureRead) -> Vec<Self> {
        let tried = Tried::of(read);
        let recordings = (tried.recordings)();
        assert!(!recordings.is_empty(), "{} has no recording", read.id);
        let servers = admitted(read, tried.parts).into_iter().flat_map(|(product, subject)| {
            recordings.iter().filter_map(move |recording| {
                let product = product.of_recording(recording)?;
                let answer = |(parts, rows): &Answer| (*parts, rows.iter().map(|row| on(product, row)).collect());
                let answers = recording.iter().map(answer).collect();
                Some(Self { product, subject: subject.clone(), proofs: proofs(product), answers, parts: tried.parts })
            })
        });
        let servers: Vec<_> = servers.collect();
        assert!(!servers.is_empty(), "no recording of {} is about a server that it admits", read.id);
        servers
    }

    /// Each part of what the read declares for this product, which a login can lack alone.
    pub fn rights(&self, read: &CaptureRead) -> Vec<Lacks> {
        let right = self.product.right(read.rights);
        assert!(right.is_some() || read.rights.is_empty(), "{} declares no right for {:?}", read.id, self.product);
        let mut lacks = Vec::new();
        for right in right.into_iter().flat_map(each) {
            // The catalog refuses nothing, so the proof doesn't notice it.
            if right != Lacks::DEFINITION {
                lacks.push(Lacks { right: right.clone(), needed: Needed::ByTheProof, has: vec![] });
            }
            lacks.push(Lacks { right, needed: Needed::ByTheRead, has: vec![] });
        }
        let mut parts = BTreeMap::<_, Vec<_>>::new();
        for part in self.parts {
            for right in self.product.right(part.rights).into_iter().flat_map(each) {
                parts.entry(right).or_default().push(part);
            }
        }
        lacks.extend(parts.into_iter().map(|(right, parts)| Lacks {
            right,
            needed: Needed::ByParts(parts),
            has: vec![],
        }));
        lacks
    }

    /// Each right that a statement asks for, although the read declares it neither for all of its answer nor for a part.
    pub fn undeclared(&self, read: &CaptureRead, sent: &[String]) -> Vec<Lacks> {
        let has: Vec<_> = self.rights(read).into_iter().map(|lacks| lacks.right).collect();
        let mut asked: BTreeSet<_> = sent.iter().flat_map(|sql| asked_rights(sql)).map(|(right, _)| right).collect();
        asked.retain(|right| !STATE.contains(right) && !has.iter().any(|has| has == right));
        let lacks = |right: &str| Lacks { right: right.into(), needed: Needed::ByParts(vec![]), has: has.clone() };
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

    /// A provider that is connected to this server.
    pub fn provider(&self, lacks: Option<&Lacks>) -> (MssqlProvider, Arc<Mutex<Asked>>) {
        let asked = Arc::new(Mutex::new(Asked::default()));
        let (server, trace, lacks) = (self.clone(), asked.clone(), lacks.cloned());
        // Each statement with its texts.
        let before = Mutex::new(Vec::new());
        let answered = move |sql: &str, parameters: &[SqlParameter], limits: &[usize]| {
            let (mut trace, mut before) = (trace.lock().unwrap(), before.lock().unwrap());
            let texts = parameters.iter().filter_map(|parameter| match parameter {
                SqlParameter::Text(text) => Some(text.as_str()),
                _ => None,
            });
            let question = [sql].into_iter().chain(texts).collect::<Vec<_>>().join("\n");
            let (proof, mut results) = server.results(&question, limits.len(), &before);
            if sql.contains(LISTS_ITS_IDS) {
                results.iter_mut().for_each(|rows| rows.retain(|row| is_listed(row, parameters)));
            }
            before.push(question);
            let asked = before.last().unwrap();
            trace.sent.push(sql.to_owned());
            if results.iter().any(|rows| is_refusal(rows)) {
                return (Err(refusal(ErrorCode::PermissionDenied, 300)), None);
            }
            let withheld = lacks.as_ref().and_then(|lacks| {
                let recorded = server.without_right(asked, &lacks.right).filter(|_| !proof);
                // An answer that names the right says itself where the server withholds something.
                if let Some((_, rows)) = recorded.filter(|(parts, _)| parts.contains(&lacks.right.as_str())) {
                    return Some(Ok(vec![rows.clone()]));
                }
                let answer = lacks.answer(sql, proof, &results)?;
                Some(recorded.filter(|_| lacks.is_expected(sql)).map_or(answer, |(_, rows)| Ok(vec![rows.clone()])))
            });
            trace.withheld |= withheld.is_some();
            (withheld.unwrap_or(Ok(results)), None)
        };
        (scripted::batch_provider(HOST, PORT, Arc::new(answered)).unwrap(), asked)
    }

    /// The first answer that fits, or as many of them as a batch has results. The proofs come after what the read recorded,
    /// and an answer without parts is for what no other one fits. It also says whether the statement only proves the owner.
    fn results(&self, asked: &str, count: usize, before: &[String]) -> (bool, Vec<Vec<Rec>>) {
        let fits = |(parts, _): &&Answer| !parts.is_empty() && parts.iter().all(|part| asked.contains(part));
        let mut named = Vec::<&Answer>::new();
        for answer in self.answers.iter().filter(fits) {
            if !named.iter().any(|(parts, _)| *parts == answer.0) {
                named.push(self.in_turn(answer, before));
            }
        }
        let named = named.into_iter().map(|answer| (false, answer));
        let proofs = self.proofs.iter().filter(fits).map(|answer| (true, answer));
        let other = self.answers.iter().filter(|(parts, _)| parts.is_empty()).map(|answer| (false, answer));
        let found: Vec<_> = named.chain(proofs).chain(other).take(count).collect();
        assert_eq!(found.len(), count, "the recording has no answer for:\n{asked}");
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
        self.answers.iter().any(|(parts, _)| parts.first().is_some_and(|part| asks_who_is_there(part)))
    }

    /// Whether the server said this text in the recording.
    pub fn said(&self, text: &str) -> bool {
        self.answers.iter().any(|(_, rows)| format!("{rows:?}").contains(text))
    }
}

/// Such a statement gets only the rows of the IDs that it lists.
const LISTS_ITS_IDS: &str = ") ids(id)";

fn is_listed(row: &Rec, parameters: &[SqlParameter]) -> bool {
    let id = integer(row, "id").unwrap();
    parameters.iter().any(|parameter| matches!(parameter, SqlParameter::Integer(listed) if *listed == id))
}

/// The rights of a declared list. A table without a schema is in the one of the table before it.
fn each(rights: &'static str) -> impl Iterator<Item = String> {
    let mut schema = "";
    rights.split(" + ").map(move |right| match right.rsplit_once('.') {
        Some((before, _)) => {
            schema = before;
            right.to_owned()
        }
        None if right.contains(' ') || right.starts_with("##") => right.to_owned(),
        None => format!("{schema}.{right}"),
    })
}

fn admitted(read: &CaptureRead, parts: &[PartWithRights]) -> Vec<(Product, CollectionSubject)> {
    // Only a server without a database of its own is asked as an instance. The statements are the same for both.
    let of_database = read.subjects.contains(&RecipeSubject::Database);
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
    // A pool can want another right for the same read than a database of its own.
    let mut declared = parts.iter().flat_map(|part| part.rights).chain(read.rights);
    let pooled = (Product::ElasticPool, CollectionSubject::Database);
    if servers.contains(&(Product::AzureDatabase, CollectionSubject::Database))
        && declared.any(|right| right.on.contains(&rights::ELASTIC_POOL))
        && !servers.contains(&pooled)
    {
        servers.push(pooled);
    }
    servers.retain(|(product, _)| read.editions.is_empty() || read.editions.contains(&product.edition()));
    assert!(!servers.is_empty(), "{} admits no server", read.id);
    servers
}

fn of_owner(owner: Owner, subjects: &[RecipeSubject]) -> Vec<(Product, CollectionSubject)> {
    const SERVERS: [Product; 2] = [Product::SqlServer, Product::ManagedInstance];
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
    let engine = culprit_mssql_knowledge::ID;
    CollectionSubject::Shared { resource: SharedResourceIdentity { engine, kind, namespace, native } }
}

pub(in crate::telemetry) fn instance_subject() -> CollectionSubject {
    let machine = NativeIdentity::new("fixture-machine").qualified("kind", "sql-server-network-machine");
    let instance = NativeIdentity::new("fixture-machine\\NATIVE").qualified("kind", "sql-server-instance");
    shared(SharedResourceKind::Instance, machine, instance)
}

pub(in crate::telemetry) fn pool_subject() -> CollectionSubject {
    let server = NativeIdentity::new("fixture-server").qualified("kind", "azure-sql-logical-server");
    shared(SharedResourceKind::Pool, server, NativeIdentity::new("fixture-pool"))
}

/// The database, and what some reads ask with it.
fn database(edition: i64) -> Rec {
    let database = local(edition, AT);
    let allowed = ["page_info_available", "page_permission", "task_space_permission"].map(|name| (name, Val::Int(1)));
    Rec::new(database.columns().map(|(name, value)| (name, value.clone())).chain(allowed))
}

/// What proves the server, the database or the pool, its clock and the load. Every read asks for them in the same way,
/// and all at one time.
fn proofs(product: Product) -> Vec<Answer> {
    let at_the_proof = |row: &Rec| vec![on(product, row)];
    let clock = Rec::of(&[("observed_at", Val::Null), ("metadata_visibility", Val::Int(1))]);
    let server = if product.edition() == 5 { azure_metadata() } else { metadata() };
    let edition = ("edition", Val::Int(product.edition()));
    vec![
        (&[AUTHORITY_CHECKS[0]], at_the_proof(&server)),
        (&[AUTHORITY_CHECKS[1]], vec![epoch(100)]),
        (&["AS catalog_database_id,sd.name AS catalog_database_name"], at_the_proof(&database(product.edition()))),
        (&["sys.dm_db_resource_stats"], vec![pressure(false)]),
        (&["sys.dm_elastic_pool_resource_stats"], vec![crate::resources::pool::test_support::pressure(AT)]),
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
        (&[MEMBERS], members()),
        (&[CLOCK], at_the_proof(&clock)),
        (
            &["AS configured_log_rate_capability FROM"],
            vec![Rec::of(&[edition.clone(), ("configured_log_rate_capability", Val::Int(1))])],
        ),
        (&[EDITION], vec![Rec::of(&[edition])]),
    ]
}

/// The same database with what limits its log.
fn with_log_limits(database: &Rec) -> Rec {
    let limits = [
        ("configured_log_database_id", Val::Int(RECORDED_DATABASE)),
        ("configured_log_group_id", Val::Int(12)),
        ("configured_log_workload_group", Val::Int(9_007_199_254_740_993)),
        ("configured_log_resource_pool", Val::Int(0)),
        ("configured_log_instance", Val::Null),
        ("configured_log_observed_at", Val::Text(AT.into())),
    ];
    Rec::new(database.columns().map(|(name, value)| (name, value.clone())).chain(limits))
}

/// A recorded row as this server has it: with the number of its database, its own release and its clock.
fn on(product: Product, row: &Rec) -> Rec {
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
    Rec::new(here)
}

const PAGE_SERVERS: &str = "request_page_server_read_capability";

fn value_on(product: Product, column: &str, recorded: &Val) -> Val {
    match column {
        "edition" | "engine_edition" => Val::Int(product.edition()),
        "major" if matches!(recorded, Val::Int(_)) => Val::Int(product.major()),
        "major" => Val::Text(product.major().to_string()),
        "observed_at" | "counter_observed_at" | "profiles_observed_from" => Val::Text(AT.into()),
        PAGE_SERVERS => Val::Int(product.page_server_reads()),
        // The rows of the catalog come from a database with another number.
        "database_id" if *recorded == Val::Int(5) => Val::Int(RECORDED_DATABASE),
        _ => recorded.clone(),
    }
}
