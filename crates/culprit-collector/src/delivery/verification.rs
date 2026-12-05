//! Durable, bounded verification pages. A private progress record is never an externally deserializable proof.
use super::sink::TelemetrySink;
use super::sink::VerificationBudget;
use culprit_evidence::delivery::contract::MAX_RANGE_RECORDS;
use culprit_evidence::delivery::range::RangeDomain;
use culprit_evidence::delivery::receipts::ReceiptPage;
use culprit_evidence::delivery::recovery::CommittedRange;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::MAX_CURSOR_BYTES;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_PAGES: u32 = 4096;
const MAX_PHYSICAL_ROWS: u32 = (MAX_RANGE_RECORDS * 4) as u32;
const MAX_CURSOR_HISTORY_BYTES: usize = 1024 * 1024;

#[derive(Clone)]
pub struct VerifiedRange<D: RangeDomain> {
    range: CommittedRange<D>,
    receipts_digest: String,
}
impl<D: RangeDomain> VerifiedRange<D> {
    pub fn committed(&self) -> &CommittedRange<D> {
        &self.range
    }
    pub fn receipts_digest(&self) -> &str {
        &self.receipts_digest
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationProgress {
    manifest: String,
    budget: VerificationBudget,
    cursor: Option<String>,
    visited: BTreeSet<String>,
    seen: Vec<u8>,
    seen_rows: u32,
    pages: u32,
    physical_rows: u32,
}
pub enum PageVerification<D: RangeDomain> {
    Pending,
    Complete(VerifiedRange<D>),
}
impl VerificationBudget {
    pub fn validate(self) -> Result<()> {
        if self.page_rows == 0
            || self.page_rows > 10_000
            || self.max_pages == 0
            || self.max_pages > MAX_PAGES
            || self.max_physical_rows == 0
            || self.max_physical_rows > MAX_PHYSICAL_ROWS
        {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        Ok(())
    }
}
impl VerificationProgress {
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-support"))]
    pub fn cursor(&self) -> Option<&str> {
        self.cursor.as_deref()
    }

    #[doc(hidden)]
    #[cfg(any(test, feature = "test-support"))]
    pub fn seen_rows(&self) -> u32 {
        self.seen_rows
    }

    pub fn new<D: RangeDomain>(range: &CommittedRange<D>, budget: VerificationBudget) -> Result<Self> {
        budget.validate()?;
        let rows = range.manifest().expected_receipts().count();
        if rows > budget.max_physical_rows as usize {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        Ok(Self {
            manifest: range.manifest_digest().into(),
            budget,
            cursor: None,
            visited: BTreeSet::new(),
            seen: vec![0; rows.div_ceil(8)],
            seen_rows: 0,
            pages: 0,
            physical_rows: 0,
        })
    }
    pub fn uses(&self, budget: VerificationBudget) -> bool {
        self.budget == budget
    }
    pub async fn step<D: RangeDomain>(
        &mut self,
        sink: &dyn TelemetrySink<D>,
        range: &CommittedRange<D>,
    ) -> Result<PageVerification<D>> {
        self.validate(range)?;
        if self.pages == self.budget.max_pages {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        sink.validate_contract(&range.manifest().contract).await?;
        let page = sink.receipts(range, self.cursor.as_deref(), self.budget.page_rows).await?;
        // Apply a whole page atomically. An invalid/retired/timed-out page cannot persist partial membership.
        let mut next = self.clone();
        match next.accept(range, page)? {
            Some(verified) => Ok(PageVerification::Complete(verified)),
            None => {
                *self = next;
                Ok(PageVerification::Pending)
            }
        }
    }
    fn validate<D: RangeDomain>(&self, range: &CommittedRange<D>) -> Result<()> {
        let rows = range.manifest().expected_receipts().count();
        let seen = self.seen.iter().map(|byte| byte.count_ones()).sum::<u32>();
        if self.manifest != range.manifest_digest()
            || self.seen.len() != rows.div_ceil(8)
            || seen != self.seen_rows
            || self.seen_rows as usize > rows
            || self.seen_rows > self.physical_rows
            || self.physical_rows > self.budget.max_physical_rows
            || u64::from(self.physical_rows) > u64::from(self.pages) * u64::from(self.budget.page_rows)
            || self.pages > self.budget.max_pages
            || self.visited.len() != self.pages as usize
            || self.visited.iter().map(String::len).sum::<usize>() > MAX_CURSOR_HISTORY_BYTES
            || self.visited.iter().any(|cursor| cursor.is_empty() || cursor.len() > MAX_CURSOR_BYTES)
            || self.cursor.as_ref().is_some_and(|cursor| !self.visited.contains(cursor))
            || (self.cursor.is_none() && self.pages != 0)
        {
            return Err(locate_error!(invalid(), "delivery.verification.progress_matches_range"));
        }
        if !rows.is_multiple_of(8) && self.seen.last().is_some_and(|byte| byte >> (rows % 8) != 0) {
            return Err(locate_error!(invalid(), "delivery.verification.unused_bits_clear"));
        }
        Ok(())
    }
    fn accept<D: RangeDomain>(
        &mut self,
        range: &CommittedRange<D>,
        page: ReceiptPage,
    ) -> Result<Option<VerifiedRange<D>>> {
        if page.rows.len() > self.budget.page_rows as usize || !page.complete {
            return Err(locate_error!(invalid(), "delivery.receipt.page_complete_and_bounded"));
        }
        self.physical_rows = self
            .physical_rows
            .checked_add(page.rows.len() as u32)
            .filter(|rows| *rows <= self.budget.max_physical_rows)
            .ok_or_else(|| locate_error!(DeliveryProblem::Capacity.error()))?;
        let expected = range
            .manifest()
            .expected_receipts()
            .enumerate()
            .map(|(ordinal, row)| (&row.key, (ordinal, row)))
            .collect::<BTreeMap<_, _>>();
        for actual in page.rows {
            let (ordinal, wanted) = expected
                .get(&actual.key)
                .copied()
                .ok_or_else(|| locate_error!(invalid(), "delivery.receipt.key_in_manifest"))?;
            if *wanted != actual {
                return Err(culprit_model::locate_error!(invalid(), "delivery.receipt.matches_manifest"));
            }
            let byte = &mut self.seen[ordinal / 8];
            let mask = 1u8 << (ordinal % 8);
            if *byte & mask == 0 {
                *byte |= mask;
                self.seen_rows += 1;
            }
        }
        self.pages += 1;
        match page.next_cursor {
            Some(cursor)
                if !cursor.is_empty() && cursor.len() <= MAX_CURSOR_BYTES && self.visited.insert(cursor.clone()) =>
            {
                if self.visited.iter().map(String::len).sum::<usize>() > MAX_CURSOR_HISTORY_BYTES {
                    return Err(locate_error!(DeliveryProblem::Capacity.error()));
                }
                self.cursor = Some(cursor);
                Ok(None)
            }
            Some(_) => Err(locate_error!(invalid(), "delivery.receipt.cursor_advances")),
            None => {
                if self.seen_rows as usize != expected.len() {
                    return Err(locate_error!(DeliveryProblem::NotReady.error()));
                }
                Ok(Some(VerifiedRange { range: range.clone(), receipts_digest: range.manifest().receipts_digest()? }))
            }
        }
    }
}
pub async fn verify<D: RangeDomain>(
    sink: &dyn TelemetrySink<D>,
    range: &CommittedRange<D>,
    budget: VerificationBudget,
) -> Result<VerifiedRange<D>> {
    let mut progress = VerificationProgress::new(range, budget)?;
    loop {
        match progress.step(sink, range).await? {
            PageVerification::Pending => (),
            PageVerification::Complete(range) => return Ok(range),
        }
    }
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
