//! Section selection for front doors after report admission.

use std::borrow::Cow;

use culprit_core::{OperationalReports, ResolvedReport, Result};
use culprit_model::{
    GenericSection, JobEntryRow, JobsSection,
    disclosure::SqlDisclosure,
    presentation::section::{Section, public_generic, public_jobs},
};
use serde_json::{Value, json};

use crate::presentation::mask::{IdentityMasker, project_generic_section, project_jobs_section};

pub struct ReportSections<'a> {
    generic: Option<&'a [GenericSection]>,
    jobs: Option<Cow<'a, JobsSection<JobEntryRow>>>,
}

impl<'a> ReportSections<'a> {
    /// Prepared scan output already carries the Jobs section qualified by the pipeline.
    pub fn prepared(report: &'a OperationalReports) -> Self {
        Self { generic: report.sections.as_deref(), jobs: report.job_section.as_deref().map(Cow::Borrowed) }
    }

    /// Retained reads re-establish Jobs from the admitted original rather than trusting cached rows.
    pub fn retained(report: &ResolvedReport<'a>) -> Result<Self> {
        Ok(Self {
            generic: report.wire().sections.as_deref(),
            jobs: culprit_core::analysis::jobs::published_section(*report.snapshot())?.map(Cow::Owned),
        })
    }

    pub fn iter(&self) -> impl Iterator<Item = Section<'_>> {
        self.generic.into_iter().flatten().map(Section::Generic).chain(self.jobs.as_deref().map(Section::Jobs))
    }

    /// Human-facing CLI output carries all rows. MCP sets a bound and reports how many rows were shown.
    pub fn write_json(&self, output: &mut Value, job_limit: Option<usize>) {
        if let Some(generic) = self.generic {
            output["sections"] = json!(generic.iter().map(public_generic).collect::<Vec<_>>());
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

    /// Project generic and job sections according to `policy` and `masker`.
    pub fn write_json_with(
        &self,
        output: &mut Value,
        job_limit: Option<usize>,
        policy: SqlDisclosure,
        masker: &IdentityMasker<'_>,
    ) {
        if let Some(generic) = self.generic {
            let projected: Vec<GenericSection> = generic
                .iter()
                .map(|section| {
                    let mut section = public_generic(section);
                    project_generic_section(&mut section, policy, masker);
                    section
                })
                .collect();
            output["sections"] = json!(projected);
        }
        if let Some(jobs) = &self.jobs {
            let mut section = public_jobs(jobs);
            if let Some(limit) = job_limit {
                let available = section.rows.len();
                section.rows.truncate(limit);
                output["job_rows"] = json!({"available": available, "presented": section.rows.len()});
            }
            project_jobs_section(&mut section, policy, masker);
            output["job_section"] = json!(section);
        }
    }
}
