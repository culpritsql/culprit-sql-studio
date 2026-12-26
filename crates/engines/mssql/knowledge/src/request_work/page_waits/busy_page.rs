//! A page in memory that sessions wait for: what it is for, what those sessions ran, and what to change.
//!
//! The address of the page and the code of the waiting requests are enough. No session has to be asked again, so this also
//! answers when every wait is long over.
use super::{
    PageReadOnce, PageWaitAddress, PageWaitObject, PageWaitObservation, PageWaitResolution, PageWaitTargetKind,
    space_page,
};
use culprit_model::{
    NativeIdentity,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::activity::{CodeContent, CodePhase, RequestCode};

pub(super) const TEMPDB: u32 = 2;
const MAX_NAMED_PROCEDURES: usize = 3;

/// The system tables that change whenever a session creates or removes a temporary table.
/// https://learn.microsoft.com/sql/relational-databases/databases/tempdb-database
const TABLES_ABOUT_TEMPORARY_TABLES: [&str; 12] = ["3", "5", "7", "9", "34", "40", "41", "54", "55", "60", "74", "75"];

/// What a page is for, as far as its address and its owner tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageContent<'a> {
    /// Which pages of a data file are in use.
    FreeSpace {
        page: PageWaitAddress,
        kind: PageWaitTargetKind,
    },
    /// Which temporary tables exist.
    TemporaryTables(&'a PageWaitObject),
    /// The rows of any other table or index.
    Table(&'a PageWaitObject),
    Unknown,
}

impl<Request> PageWaitObservation<Request> {
    /// What the page is for. `None` if nobody could look at it.
    pub fn content(&self) -> Option<PageContent<'_>> {
        if let Some(target) = &self.target {
            let header = &target.header;
            let page =
                PageWaitAddress { database_id: header.database_id, file_id: header.file_id, page_id: header.page_id };
            return Some(PageContent::new(page, target.object.as_ref()));
        }
        let page = self.observed_address.filter(|_| self.resolution == PageWaitResolution::ReadOnce)?;
        let owner = self.read_once.as_ref().and_then(PageReadOnce::owner);
        Some(if self.wait_is_over() { PageContent::read_later(page, owner) } else { PageContent::new(page, owner) })
    }
}

impl<'a> PageContent<'a> {
    /// The owner was read while the session waited.
    pub fn new(page: PageWaitAddress, owner: Option<&'a PageWaitObject>) -> Self {
        match (space_page(page.page_id), owner) {
            (Some(kind), _) => Self::FreeSpace { page, kind },
            (None, Some(owner)) if page.database_id == TEMPDB && records_temporary_tables(owner) => {
                Self::TemporaryTables(owner)
            }
            (None, Some(owner)) => Self::Table(owner),
            (None, None) => Self::Unknown,
        }
    }

    /// What the number of the page tells by itself, before anybody has looked at it.
    pub fn by_number(native: &str) -> Option<Self> {
        let page = PageWaitAddress::parse_sql_server_resource(native)?;
        space_page(page.page_id).map(|kind| Self::FreeSpace { page, kind })
    }

    /// The owner was read after the wait. In tempdb a page can belong to another temporary table seconds later, so only a
    /// system table counts there.
    pub fn read_later(page: PageWaitAddress, owner: Option<&'a PageWaitObject>) -> Self {
        let lasts = |owner: &&PageWaitObject| page.database_id != TEMPDB || records_temporary_tables(owner);
        Self::new(page, owner.filter(lasts))
    }

    /// What the page is for, and which procedures waited for it.
    pub fn explain(&self, waits: &[WaitingCode<'_>]) -> Message {
        let mut said = vec![self.describe()];
        let all = waits.iter().fold(0_u32, |all, wait| all.saturating_add(wait.waits));
        let named = most_frequent_procedures(waits);
        let theirs = named.iter().fold(0_u32, |sum, procedure| sum.saturating_add(procedure.waits));
        if theirs > 0 {
            let names = named.iter().map(|procedure| procedure.name.to_owned()).collect::<Vec<_>>();
            said.push(message!(
                "view.page_waits.page.procedures",
                waits = MessageValue::Digits(theirs.to_string()),
                all = MessageValue::Digits(all.to_string()),
                procedures = MessageValue::list(&names)
            ));
        }
        let ended = waits.iter().filter(|wait| wait.ends_procedure());
        let ended = ended.fold(0_u32, |sum, wait| sum.saturating_add(wait.waits));
        if matches!(self, Self::TemporaryTables(_)) && ended > all / 2 {
            said.push(message!("view.page_waits.page.cleanup"));
        }
        Message::paragraph(said)
    }

    fn describe(&self) -> Message {
        match self {
            Self::FreeSpace { kind, .. } => message!(
                "view.page_waits.unexplained.space",
                kind = MessageValue::keyword(match kind {
                    PageWaitTargetKind::Gam => "gam",
                    PageWaitTargetKind::Sgam => "sgam",
                    _ => "pfs",
                })
            ),
            Self::TemporaryTables(owner) => message!("view.page_waits.page.temporary_tables", table = table(owner)),
            Self::Table(owner) => match &owner.index_name {
                Some(index) => {
                    message!("view.page_waits.page.index", table = table(owner), index = MessageValue::name(index))
                }
                None => message!("view.page_waits.page.table", table = table(owner)),
            },
            Self::Unknown => message!("view.page_waits.page.unknown"),
        }
    }

    /// What to change. `None` if the content of the page doesn't say it.
    pub fn advice(&self) -> Option<Message> {
        match self {
            Self::TemporaryTables(_) => Some(message!("view.page_waits.page.advice.temporary_tables")),
            Self::FreeSpace { page, .. } if page.database_id == TEMPDB => {
                Some(message!("view.page_waits.page.advice.tempdb_files"))
            }
            Self::FreeSpace { .. } | Self::Table(_) | Self::Unknown => None,
        }
    }
}

/// What a waiting request ran, and how many waits were like it.
#[derive(Clone, Copy)]
pub struct WaitingCode<'a> {
    pub code: Option<&'a RequestCode>,
    pub waits: u32,
}

impl<'a> WaitingCode<'a> {
    /// The procedure had run its last statement and wasn't over yet.
    fn ends_procedure(&self) -> bool {
        self.module().is_some() && self.code.is_some_and(|code| code.phase == CodePhase::Ended)
    }

    fn module(&self) -> Option<(&'a NativeIdentity, Option<&'a str>)> {
        match &self.code?.content {
            CodeContent::Module { object, name, .. } => Some((object, name.as_deref())),
            CodeContent::Batch { .. } | CodeContent::Unknown => None,
        }
    }
}

struct Procedure<'a> {
    object: &'a NativeIdentity,
    name: &'a str,
    waits: u32,
}

/// The most frequent first. A procedure without a name can't be shown, but the total still counts its waits.
fn most_frequent_procedures<'a>(waits: &[WaitingCode<'a>]) -> Vec<Procedure<'a>> {
    let mut procedures: Vec<Procedure<'a>> = Vec::new();
    for wait in waits {
        let Some((object, Some(name))) = wait.module() else { continue };
        match procedures.iter_mut().find(|procedure| procedure.object == object) {
            Some(procedure) => procedure.waits = procedure.waits.saturating_add(wait.waits),
            None => procedures.push(Procedure { object, name, waits: wait.waits }),
        }
    }
    procedures.sort_by(|left, right| right.waits.cmp(&left.waits).then_with(|| left.name.cmp(right.name)));
    procedures.truncate(MAX_NAMED_PROCEDURES);
    procedures
}

fn records_temporary_tables(owner: &PageWaitObject) -> bool {
    TABLES_ABOUT_TEMPORARY_TABLES.contains(&owner.native.id.as_str())
}

fn table(owner: &PageWaitObject) -> MessageValue {
    MessageValue::name(&format!("{}.{}", owner.schema, owner.name))
}

#[cfg(test)]
mod tests;
