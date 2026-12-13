use super::{PageWaitWriterObservation, hash, invalid};
use crate::telemetry::{ActivityFrameEvidence, ActivityWaitFocus, CollectionDescription, PageWaitObservation};
use culprit_model::error::Result;
use culprit_mssql::request_work::page_waits::{
    MappedPageTarget, PageWaitAddress, focus::WriterSelection, writers::PageWaitWriterRequest,
};
use culprit_protocol::{DiagnosticEvidenceRef, NativeReadContext};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct PageWaitWriterFocus {
    pub waiter: ActivityWaitFocus,
    pub page: DiagnosticEvidenceRef,
    pub address: PageWaitAddress,
    pub target: Box<MappedPageTarget>,
    pub candidates: Vec<PageWaitWriterRequest>,
}

impl PageWaitWriterFocus {
    /// This SQL Server question needs a known original database role and one qualified native local owner.
    /// Read-only is a known role; neither role permits mutation or establishes that a plan executed a write.
    pub fn accepts_waiter(waiter: &ActivityWaitFocus) -> bool {
        waiter.is_valid() && WriterSelection::accepts_waiter(waiter.participant().request_origin(), &waiter.resource)
    }

    fn native_selection(&self) -> Option<WriterSelection<'_>> {
        if !self.waiter.is_valid() {
            return None;
        }
        let waiter = self.waiter.participant();
        WriterSelection::new(
            waiter.request_origin(),
            &waiter.parent,
            &self.page,
            &self.waiter.resource,
            self.address,
            &self.target,
            &self.candidates,
        )
    }

    pub fn is_valid(&self) -> bool {
        self.native_selection().is_some()
    }

    pub fn key(&self) -> Result<String> {
        self.native_selection().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        self.encoded_key()
    }

    fn encoded_key(&self) -> Result<String> {
        hash(&("page-wait-writer-focus-v1", self))
    }

    /// The frame authenticates request generations and statements for the entire candidate roster.
    pub fn matches_activity_frame(&self, frame: &ActivityFrameEvidence<'_>) -> bool {
        let original = self.waiter.participant();
        self.is_valid()
            && frame.matches_page_activity(original)
            && self.candidates.iter().all(|candidate| {
                frame.row(&candidate.key).is_some_and(|row| {
                    frame.has_session_generation_authority(&candidate.key.session)
                        && row.reference == Some(&candidate.parent)
                        && candidate.matches_request(&original.target, row.observation)
                })
            })
    }

    pub fn matches_page(
        &self,
        source: &CollectionDescription,
        row: &PageWaitObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> bool {
        &self.page == reference
            && source.target == self.waiter.participant().target
            && source.partition == self.waiter.participant().partition
            && source.captured_range().is_ok_and(|range| range.scope_id == reference.source_scope_id)
            && crate::telemetry::page_wait_fits_source(row, source)
            && self.native_selection().is_some_and(|selected| selected.matches_page(row))
    }

    pub fn accepts_observation(&self, context: &NativeReadContext, row: &PageWaitWriterObservation) -> bool {
        self.native_selection().is_some_and(|selected| {
            self.encoded_key().is_ok_and(|key| key == row.focus_key) && selected.accepts_observation(context, row)
        })
    }
}
