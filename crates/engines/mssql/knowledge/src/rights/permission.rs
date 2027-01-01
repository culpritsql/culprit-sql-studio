//! What a right shows, of what, and on which platform. The texts for an administrator are made from that, so nothing has to
//! look for a part of a name.
use culprit_model::error::DeclaredRight;

/// A kind of server that has a right of its own for the same thing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Platform {
    Since2022,
    Before2022,
    ManagedInstance,
    Azure,
    ElasticPool,
    Basic,
    S0,
    S1,
}

impl Platform {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Since2022 => "SQL Server 2022+",
            Self::Before2022 => "SQL Server 2012-2019",
            Self::ManagedInstance => "Azure SQL Managed Instance",
            Self::Azure => "Azure SQL Database",
            Self::ElasticPool => "Azure SQL elastic pool",
            Self::Basic => "Basic",
            Self::S0 => "S0",
            Self::S1 => "S1",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum View {
    /// Who is connected, what runs, and what it uses.
    State,
    /// The parts of it that have rights of their own since SQL Server 2022.
    PerformanceState,
    SecurityState,
    /// Which objects there are, and what they are made of. Without it the server refuses nothing. It leaves out the objects
    /// that the login may not see, and says nothing.
    Definition,
}

/// A table of `msdb`. No right on the server or on the database shows its rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Table {
    SuspectPages,
    Backups,
    Jobs,
    JobSteps,
    JobHistory,
    JobActivity,
    AgentSessions,
}

/// One right that an administrator can give.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Permission {
    /// What it shows of the whole server. It covers the same one on each database.
    Server(View),
    /// What it shows of the database that the login is connected to.
    Database(View),
    /// What it shows of the whole server, as a role. Azure SQL Database has no other right on a server.
    Role(View),
    /// The names of all databases of the server.
    DatabaseNames,
    /// Being let into the database at all.
    Connect,
    Rows(Table),
}

/// What the name of a right to a table begins with.
const IN_MSDB: &str = "SELECT ON msdb.dbo.";
const AND: &str = " + ";

impl Permission {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Server(View::State) => "VIEW SERVER STATE",
            Self::Server(View::PerformanceState) => "VIEW SERVER PERFORMANCE STATE",
            Self::Server(View::SecurityState) => "VIEW SERVER SECURITY STATE",
            Self::Server(View::Definition) => "VIEW ANY DEFINITION",
            Self::Database(View::State) => "VIEW DATABASE STATE",
            Self::Database(View::PerformanceState) => "VIEW DATABASE PERFORMANCE STATE",
            Self::Database(View::SecurityState) => "VIEW DATABASE SECURITY STATE",
            Self::Database(View::Definition) => "VIEW DEFINITION",
            Self::Role(View::State) => "##MS_ServerStateReader##",
            Self::Role(View::PerformanceState) => "##MS_ServerPerformanceStateReader##",
            Self::Role(View::SecurityState) => "##MS_ServerSecurityStateReader##",
            Self::Role(View::Definition) => "##MS_DefinitionReader##",
            Self::DatabaseNames => "VIEW ANY DATABASE",
            Self::Connect => "CONNECT",
            Self::Rows(Table::SuspectPages) => "SELECT ON msdb.dbo.suspect_pages",
            Self::Rows(Table::Backups) => "SELECT ON msdb.dbo.backupset",
            Self::Rows(Table::Jobs) => "SELECT ON msdb.dbo.sysjobs",
            Self::Rows(Table::JobSteps) => "SELECT ON msdb.dbo.sysjobsteps",
            Self::Rows(Table::JobHistory) => "SELECT ON msdb.dbo.sysjobhistory",
            Self::Rows(Table::JobActivity) => "SELECT ON msdb.dbo.sysjobactivity",
            Self::Rows(Table::AgentSessions) => "SELECT ON msdb.dbo.syssessions",
        }
    }

    /// The server refuses to show a state without such a right.
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn shows_a_state(self) -> bool {
        matches!(self, Self::Server(shows) | Self::Database(shows) | Self::Role(shows) if shows != View::Definition)
    }

    /// Without this one the catalog leaves objects of the database out.
    const fn shows_every_object(self) -> bool {
        matches!(self, Self::Database(View::Definition))
    }
}

/// What a login needs on these platforms, or on all of them if none is named. It needs `first` and everything `beside` it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Right {
    first: Permission,
    beside: &'static [Permission],
    /// Without this one the server answers and leaves rows out.
    pub(super) every_row: Option<Permission>,
    pub on: &'static [Platform],
}

impl Right {
    pub(super) const fn on(first: Permission, on: &'static [Platform]) -> Self {
        Self { first, beside: &[], every_row: None, on }
    }

    pub(super) const fn everywhere(first: Permission) -> Self {
        Self::on(first, &[])
    }

    pub(super) const fn and(self, beside: &'static [Permission]) -> Self {
        Self { beside, ..self }
    }

    pub(super) const fn to_every_row(self, every_row: Permission) -> Self {
        Self { every_row: Some(every_row), ..self }
    }

    /// Everything that it needs.
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn all(self) -> impl Iterator<Item = Permission> {
        [self.first].into_iter().chain(self.beside.iter().copied())
    }

    const fn shows_every_object(&self) -> bool {
        let (mut shows, mut at) = (self.first.shows_every_object(), 0);
        while at < self.beside.len() {
            shows |= self.beside[at].shows_every_object();
            at += 1;
        }
        shows
    }

    /// The name of one `beside`, after what comes before it. Of a table after a table it's only the table.
    const fn name_beside(&self, at: usize) -> &'static str {
        let before = if at == 0 { self.first } else { self.beside[at - 1] };
        let (name, is_next_table) = (self.beside[at].name(), matches!(before, Permission::Rows(_)));
        if is_next_table && matches!(self.beside[at], Permission::Rows(_)) {
            name.split_at(IN_MSDB.len()).1
        } else {
            name
        }
    }

    pub(super) const fn length(&self) -> usize {
        let (mut length, mut at) = (self.first.name().len(), 0);
        while at < self.beside.len() {
            length += AND.len() + self.name_beside(at).len();
            at += 1;
        }
        length
    }

    pub(super) const fn text<const LENGTH: usize>(&self) -> [u8; LENGTH] {
        let (mut text, mut at) = ([0; LENGTH], 0);
        let mut end = written(&mut text, 0, self.first.name());
        while at < self.beside.len() {
            end = written(&mut text, end, AND);
            end = written(&mut text, end, self.name_beside(at));
            at += 1;
        }
        assert!(end == LENGTH);
        text
    }

    pub(super) const fn platforms<const COUNT: usize>(&self) -> [&'static str; COUNT] {
        let (mut names, mut at) = ([""; COUNT], 0);
        while at < COUNT {
            names[at] = self.on[at].name();
            at += 1;
        }
        names
    }
}

const fn written(text: &mut [u8], from: usize, name: &str) -> usize {
    let mut at = 0;
    while at < name.len() {
        text[from + at] = name.as_bytes()[at];
        at += 1;
    }
    from + at
}

/// What a login needs for one thing, which on each platform is another right.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights {
    pub(super) each: &'static [Right],
    /// The same as an administrator reads it.
    pub named: &'static [DeclaredRight],
}

impl Rights {
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn each(self) -> impl Iterator<Item = Right> {
        self.each.iter().copied()
    }

    pub(crate) const fn is_empty(self) -> bool {
        self.each.is_empty()
    }

    /// Whether the login needs the right without which the catalog leaves objects out.
    pub(crate) const fn show_every_object(self) -> bool {
        let (mut show, mut at) = (false, 0);
        while at < self.each.len() {
            show |= self.each[at].shows_every_object();
            at += 1;
        }
        show
    }
}
