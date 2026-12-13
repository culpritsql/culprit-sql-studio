//! Section selection for front doors after report admission.

use std::borrow::Cow;

use culprit_core::{ResolvedReport, SectionSet};
use culprit_model::error::Result;
use culprit_model::{
    GenericSection, JobEntryRow, JobsSection,
    disclosure::SqlDisclosure,
    presentation::section::{Section, public_generic, public_jobs},
};
use serde_json::{Value, json};

use crate::presentation::mask::{IdentityMasker, project_generic_section, project_jobs_section};

pub struct ReportSections<'a> {
    generic: Vec<Cow<'a, GenericSection>>,
    jobs: Option<Cow<'a, JobsSection<JobEntryRow>>>,
}

impl<'a> ReportSections<'a> {
    /// Prepared scan output already carries the Jobs section qualified by the pipeline.
    pub fn prepared(report: &'a SectionSet) -> Self {
        Self { generic: report.generic().map(Cow::Borrowed).collect(), jobs: report.jobs().map(Cow::Borrowed) }
    }

    /// Retained reads re-establish Jobs from the admitted original rather than trusting cached rows.
    pub fn retained(report: &ResolvedReport<'a>) -> Result<Self> {
        Ok(Self {
            generic: report.wire().sections.generic().map(Cow::Borrowed).collect(),
            jobs: culprit_core::analysis::jobs::published_section(*report.snapshot())?.map(Cow::Owned),
        })
    }

    pub fn iter(&self) -> impl Iterator<Item = Section<'_>> {
        self.generic
            .iter()
            .map(|section| Section::Generic(section.as_ref()))
            .chain(self.jobs.as_deref().map(Section::Jobs))
    }

    /// Human-facing CLI output carries all rows. MCP sets a bound and reports how many rows were shown.
    pub fn write_json(&self, output: &mut Value, job_limit: Option<usize>) {
        if !self.generic.is_empty() {
            output["sections"] = json!(self.generic.iter().map(|section| public_generic(section)).collect::<Vec<_>>());
        }
        if let Some(jobs) = &self.jobs {
            let mut section = public_jobs(jobs);
            if let Some(limit) = job_limit {
                let available = section.rows.len();
                section.rows.truncate(limit);
                output["job_rows"] = json!({"available": available, "presented": section.rows.len()});
            }
            output["job_section"] = json!(section);
        }
    }

    /// Apply disclosure once to admitted rows before choosing the display format.
    pub fn projected(mut self, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Self {
        for section in &mut self.generic {
            project_generic_section(section.to_mut(), policy, masker);
        }
        if let Some(jobs) = &mut self.jobs {
            project_jobs_section(jobs.to_mut(), policy, masker);
        }
        self
    }
}
