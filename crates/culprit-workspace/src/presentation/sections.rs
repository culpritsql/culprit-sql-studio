//! Section selection for front doors after report admission.

use std::borrow::Cow;
use std::collections::BTreeSet;

use culprit_core::{ResolvedReport, SectionSet};
use culprit_model::error::Result;
use culprit_model::{
    GenericSection, JobEntryRow, JobsSection,
    disclosure::SqlDisclosure,
    format::digits,
    presentation::section::{Section, public_generic, public_jobs},
    t,
};
use serde_json::{Value, json};

use crate::presentation::mask::project_generic_section;

/// How many entries of a section a terminal or an agent gets from one saved read.
pub(crate) const BRIEF_ENTRY_LIMIT: usize = 5;

pub struct ReportSections<'a> {
    generic: Vec<Cow<'a, GenericSection>>,
    jobs: Option<Cow<'a, JobsSection<JobEntryRow>>>,
}

/// The titles of all sections that the engines of this roster declare, each once.
pub fn declared_titles(roster: &culprit_model::Roster) -> Vec<String> {
    let mut titles = BTreeSet::new();
    for engine in roster.engines() {
        let sections = culprit_core::native_spec(engine).sections();
        let generic = sections.generic_sections().iter().map(|section| section.title);
        let jobs = sections.jobs_declaration().map(|jobs| jobs.title());
        titles.extend(generic.chain(jobs).map(|title| title.localized().text().to_owned()));
    }
    titles.into_iter().collect()
}

/// A labelled section with only its first entries, and how many it has. The original stays in the saved evidence.
fn brief(section: &GenericSection) -> (GenericSection, usize) {
    let mut shown = public_generic(section);
    shown.body.entries.truncate(BRIEF_ENTRY_LIMIT);
    (shown, section.body.entries.len())
}

/// The section as its reader may see it. Without a policy it's the operator who saved the read.
pub fn projected(section: &GenericSection, policy: Option<SqlDisclosure>) -> GenericSection {
    let mut section = section.clone();
    if let Some(policy) = policy {
        project_generic_section(&mut section, policy);
    }
    section
}

/// The same for an agent, with how many entries it left out.
pub fn brief_json(section: &GenericSection) -> Value {
    let (shown, available) = brief(section);
    let mut value = json!(shown);
    value["entries"] = json!({"available": available, "presented": shown.body.entries.len()});
    value
}

pub fn brief_text(section: &GenericSection) -> String {
    let (shown, available) = brief(section);
    let mut text = Section::Generic(&shown).text();
    if available > shown.body.entries.len() {
        text.push('\n');
        text.push_str(&t!(
            "evidence.cli.entries_shown",
            shown = digits(shown.body.entries.len().to_string()),
            available = digits(available.to_string())
        ));
    }
    text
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

    /// Human-facing CLI output carries all rows. MCP takes the first ones and says how many there are.
    pub fn write_json(&self, output: &mut Value, brief: bool) {
        if !self.generic.is_empty() {
            let shown = |section: &Cow<'_, GenericSection>| match brief {
                true => brief_json(section),
                false => json!(public_generic(section)),
            };
            output["sections"] = self.generic.iter().map(shown).collect();
        }
        if let Some(jobs) = &self.jobs {
            let mut section = public_jobs(jobs);
            if brief {
                let available = section.rows.len();
                section.rows.truncate(BRIEF_ENTRY_LIMIT);
                output["job_rows"] = json!({"available": available, "presented": section.rows.len()});
            }
            output["job_section"] = json!(section);
        }
    }
}
