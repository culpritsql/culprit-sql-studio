//! The host supplies check preparation and report assembly after retained inputs have been bound.
use crate::{Report, SnapshotDraft as Snapshot};
use culprit_check_kit::Contributions;
use culprit_model::{Capability, Engine, Result, Roster};
use std::collections::BTreeSet;
use std::sync::Arc;

pub type ReportInput<'a> = culprit_protocol::ReportInput<'a, Snapshot, Contributions>;

pub trait ReportPartsBuilder: Send + Sync {
    fn archive_placeholder_sources(&self, _owner: Engine) -> &'static [&'static str] {
        &[]
    }
    fn required_capabilities(&self, roster: &Roster) -> BTreeSet<Capability>;
    fn build(&self, input: ReportInput<'_>) -> Result<Report>;
}

/// Live analysis and retained replay use the same prepared check slots.
impl ReportPartsBuilder for culprit_core::analysis::Pipeline {
    fn archive_placeholder_sources(&self, owner: Engine) -> &'static [&'static str] {
        crate::native_spec(owner).scan().sources().archive
    }

    fn required_capabilities(&self, roster: &Roster) -> BTreeSet<Capability> {
        let mut capabilities = BTreeSet::new();
        for check in self.checks() {
            check.extend_capabilities(culprit_model::CheckEngines::Admitted(roster), &mut capabilities);
        }
        capabilities
    }

    fn build(&self, input: ReportInput<'_>) -> Result<Report> {
        self.run_with_contributions(input.snapshot, input.roster, input.owner, input.contributions)
    }
}

impl<T: ReportPartsBuilder + ?Sized> ReportPartsBuilder for Arc<T> {
    fn archive_placeholder_sources(&self, owner: Engine) -> &'static [&'static str] {
        (**self).archive_placeholder_sources(owner)
    }

    fn required_capabilities(&self, roster: &Roster) -> BTreeSet<Capability> {
        (**self).required_capabilities(roster)
    }

    fn build(&self, input: ReportInput<'_>) -> Result<Report> {
        (**self).build(input)
    }
}
