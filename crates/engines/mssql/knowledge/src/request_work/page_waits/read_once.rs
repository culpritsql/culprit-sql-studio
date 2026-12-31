//! What a page belonged to at one moment.
//!
//! Most waits for a page in memory last milliseconds, so the question about the page comes after them. The answer still
//! helps for a short time, because a page seldom gets another owner. It proves nothing about the wait, so it never
//! becomes the target and makes nobody responsible.
use super::{
    PageWaitAddress, PageWaitObject, PageWaitObservation, PageWaitRecheck, PageWaitRequest, PageWaitResolution,
    RequestPageEvidence,
    busy_page::{PageContent, TEMPDB},
    names_a_table, space_page,
};
use culprit_model::{
    ActivityScopeBasis, NativeIdentity,
    i18n::{Message, MessageValue},
    message,
    request_code::NameLookup,
    time::ObservationBounds,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use ts_rs::TS;

/// Later, the table of a page says nothing about the wait any more.
const TABLE_COUNTS_FOR: Duration = Duration::from_secs(120);

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct PageReadOnce {
    /// The poll that saw the wait.
    pub wait_seen_at: String,
    pub observed_at: String,
    /// `None` if the page belonged to no table, or if SQL Server didn't name the table. Only the words about the page may
    /// use it. Another rule could take it for the page that was waited for.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    object: Option<PageWaitObject>,
    /// How to find the name of the table, if SQL Server didn't show it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    object_lookup: Option<NameLookup>,
}

impl PageReadOnce {
    pub fn new(
        page: PageWaitAddress,
        wait_seen_at: String,
        observed_at: String,
        object: Option<PageWaitObject>,
    ) -> Self {
        let counts = Self::counts(page, &wait_seen_at, &observed_at);
        let object = object.filter(|object| counts && names_a_table(object));
        Self { wait_seen_at, observed_at, object, object_lookup: None }
    }

    /// Without a table, this says how to find it.
    pub fn or_lookup(self, lookup: Option<NameLookup>) -> Self {
        Self { object_lookup: lookup.filter(|_| self.object.is_none()), ..self }
    }

    /// Whether the owner of this page still says something at this moment. The system tables of tempdb keep their pages.
    pub fn counts(page: PageWaitAddress, wait_seen_at: &str, now: &str) -> bool {
        page.database_id == TEMPDB
            || ObservationBounds::new(wait_seen_at, now).is_some_and(|gap| gap.duration_at_most(TABLE_COUNTS_FOR))
    }

    pub(crate) fn owner(&self) -> Option<&PageWaitObject> {
        self.object.as_ref()
    }

    pub(crate) fn lookup(&self) -> Option<&NameLookup> {
        self.object_lookup.as_ref()
    }

    pub(crate) fn owner_id_mut(&mut self) -> Option<&mut NativeIdentity> {
        self.object.as_mut().map(|object| &mut object.native)
    }

    fn is_valid(&self, page: PageWaitAddress, bounds: &ObservationBounds) -> bool {
        bounds.contains(&self.observed_at)
            && ObservationBounds::new(&self.wait_seen_at, &self.observed_at).is_some()
            && self
                .object
                .as_ref()
                .is_none_or(|object| names_a_table(object) && Self::counts(page, &self.wait_seen_at, &self.observed_at))
            && self.object_lookup.as_ref().is_none_or(|lookup| self.object.is_none() && lookup.is_valid())
    }
}

impl<Request> PageWaitObservation<Request> {
    /// A check showed that the request waited no longer.
    pub fn wait_is_over(&self) -> bool {
        let last = self.after_check.as_ref().or(self.before_check.as_ref());
        last.is_some_and(PageWaitRecheck::ends_wait)
    }

    /// Whether all that it says about the page is what the page belonged to when nobody waited any more.
    pub fn came_after_wait(&self) -> bool {
        self.target.is_none() && self.wait_is_over()
    }

    /// How to find the name of the table, if the login may not see it.
    pub(super) fn object_lookup(&self) -> Option<&NameLookup> {
        match &self.target {
            Some(target) => target.object_lookup.as_ref(),
            None => self.read_once.as_ref()?.lookup(),
        }
    }

    /// When SQL Server said what the page belongs to, and what can have happened before.
    pub(super) fn how_owner_is_known(&self, content: &PageContent<'_>) -> Vec<Message> {
        let Some(read) = self.read_once.as_ref().filter(|read| read.object.is_some()) else { return Vec::new() };
        let over = self.wait_is_over();
        let gap = ObservationBounds::new(&read.wait_seen_at, &read.observed_at).and_then(|gap| gap.duration());
        let at = || {
            message!(
                "view.page_waits.page.read_once",
                over = MessageValue::keyword(if over { "yes" } else { "no" }),
                after = MessageValue::Duration(gap.unwrap_or_default().as_millis() as f64),
                at = MessageValue::Timestamp(read.observed_at.clone())
            )
        };
        match content {
            PageContent::Unknown => vec![message!("view.page_waits.page.reused")],
            PageContent::Table(_) if over => vec![at(), message!("view.page_waits.page.other_owner")],
            _ => vec![at()],
        }
    }
}

impl PageWaitRecheck {
    pub(crate) fn ends_wait(&self) -> bool {
        self.request.ends_wait(self.wait)
    }
}

impl<Request: PageWaitRequest> PageWaitObservation<Request> {
    /// The number of a page that records free space says what it is, so nobody reads that one.
    pub(super) fn fits_read_once(&self, bounds: &ObservationBounds) -> bool {
        if self.resolution != PageWaitResolution::ReadOnce {
            return self.read_once.is_none();
        }
        // A task is followed to its page, except when that can belong to any database: a server was asked, or everybody
        // shares the page.
        let is_followed = |address: PageWaitAddress| {
            self.task_wait.is_some()
                && self.request.scope() != ActivityScopeBasis::InstanceMember
                && address.database_id != TEMPDB
        };
        self.before_check.is_some()
            && self.observed_address.is_some_and(|address| {
                !is_followed(address)
                    && match &self.read_once {
                        Some(read) => read.is_valid(address, bounds),
                        None => space_page(address.page_id).is_some(),
                    }
            })
    }
}

#[cfg(test)]
mod tests;
