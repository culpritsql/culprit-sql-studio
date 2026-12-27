//! A page in memory that sessions wait for: what it is for, and what to change.
//!
//! The address of the page and the code of the waiting requests are enough. No session has to be asked again, so this also
//! answers when every wait is long over.
use super::{
    PageReadOnce, PageWaitAddress, PageWaitObject, PageWaitObservation, PageWaitResolution, PageWaitTargetKind,
    space_page,
};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::activity::{CodeContent, CodePhase, RequestCode};

pub(super) const TEMPDB: u32 = 2;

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

    /// SQL Server removes the temporary tables of a procedure after its last statement. The waits fit that if most of those
    /// who waited had run theirs and weren't over yet.
    pub fn cleanup<'r>(&self, waiting: impl Iterator<Item = Option<&'r RequestCode>>) -> Option<Message> {
        let ends_procedure =
            |code: &RequestCode| code.phase == CodePhase::Ended && matches!(code.content, CodeContent::Module { .. });
        let (mut all, mut ended) = (0, 0);
        for code in waiting {
            all += 1;
            ended += usize::from(code.is_some_and(ends_procedure));
        }
        (matches!(self, Self::TemporaryTables(_)) && ended > all / 2).then(|| message!("view.page_waits.page.cleanup"))
    }

    /// What the page is for.
    pub fn explain(&self) -> Message {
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

fn records_temporary_tables(owner: &PageWaitObject) -> bool {
    TABLES_ABOUT_TEMPORARY_TABLES.contains(&owner.native.id.as_str())
}

fn table(owner: &PageWaitObject) -> MessageValue {
    MessageValue::name(&format!("{}.{}", owner.schema, owner.name))
}

#[cfg(test)]
mod tests;
