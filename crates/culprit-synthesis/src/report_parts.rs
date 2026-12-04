//! The host supplies check preparation and report assembly after retained inputs have been bound.
use culprit_check_kit::Contributions;
use culprit_core::{Report, Snapshot};
use culprit_model::{Capability, Engine, Result, Roster, error_detail::DeliveryProblem};
use std::collections::BTreeSet;
use std::sync::Arc;

/// One admitted report input. The legacy snapshot remains opaque to the publication and storage layers.
pub struct ReportInput<'a> {
    pub snapshot: Snapshot,
    pub roster: &'a Roster,
    pub owner: Engine,
    pub contributions: &'a Contributions,
}

pub trait ReportPartsBuilder: Send + Sync {
    fn archive_placeholder_sources(&self, _owner: Engine) -> &'static [&'static str] {
        &[]
    }
    fn required_capabilities(&self, roster: &Roster) -> BTreeSet<Capability>;
    fn build(&self, input: ReportInput<'_>) -> Result<Report>;
}

/// Current built-in assembly. Hosts using declared meaning install a builder that consumes its contributions.
impl ReportPartsBuilder for culprit_checks::Pipeline {
    fn archive_placeholder_sources(&self, owner: Engine) -> &'static [&'static str] {
        culprit_core::native_spec(owner).archive_placeholder_sources()
    }

    fn required_capabilities(&self, roster: &Roster) -> BTreeSet<Capability> {
        self.checks()
            .iter()
            .flat_map(|check| check.info_in(culprit_core::CheckEngines::Admitted(roster)).requires)
            .collect()
    }

    fn build(&self, input: ReportInput<'_>) -> Result<Report> {
        if *input.contributions != Contributions::default() {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        self.run_admitted(input.snapshot, input.roster, input.owner)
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
