//! Keep the storage and client contract typed. The CLI's version-one JSON
//! field layout is an output projection of the same disclosed payloads.
use culprit_check_kit::own_reports::{OwnReport, ReportBody};
use culprit_core::{NativeDetail, Report, ReportSection, SectionSet, SharedDetail};
use serde::ser::{Serialize, SerializeMap, Serializer};

#[derive(serde::Serialize)]
pub struct DisplayReport<'a> {
    sections: &'a SectionSet,
    #[serde(flatten)]
    fields: DisplayFields<'a>,
}

#[derive(serde::Serialize)]
struct DisplayFields<'a> {
    snapshot: &'a culprit_core::SnapshotDraft,
    findings: &'a [culprit_core::Finding],
    locked: &'a [culprit_model::finding::LockedCheck],
    summary: &'a culprit_model::finding::Summary,
    assessments: &'a [culprit_model::check_evidence::CheckAssessment],
    #[serde(skip_serializing_if = "<[culprit_model::refinement::RefinementDecision]>::is_empty")]
    refinement: &'a [culprit_model::refinement::RefinementDecision],
    provenance: &'a culprit_model::analysis_provenance::AnalysisProvenance,
}

/// Replay inputs and retained originals stay in the report store.
pub fn display(report: &Report) -> DisplayReport<'_> {
    let Report { sections, snapshot, findings, locked, summary, assessments, refinement, provenance, evidence: _ } =
        report;
    DisplayReport {
        sections,
        fields: DisplayFields { snapshot, findings, locked, summary, assessments, refinement, provenance },
    }
}

impl<'a> DisplayReport<'a> {
    /// Called only after the output disclosure policy has run.
    pub fn cli_v1(self) -> impl Serialize + 'a {
        #[derive(serde::Serialize)]
        struct CliReport<'a> {
            #[serde(flatten)]
            sections: CliSections<'a>,
            #[serde(flatten)]
            fields: DisplayFields<'a>,
        }
        CliReport { sections: CliSections(self.sections), fields: self.fields }
    }
}

struct CliSections<'a>(&'a SectionSet);

impl Serialize for CliSections<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let sections = self.0;
        let mut map = serializer.serialize_map(None)?;
        let generic = sections.generic().collect::<Vec<_>>();
        if !generic.is_empty() {
            map.serialize_entry("sections", &generic)?;
        }
        // These arrays were mandatory in the initial public schema.
        map.serialize_entry("index_configuration", sections.index_configuration().unwrap_or_default())?;
        map.serialize_entry("indexed_views", sections.indexed_views().unwrap_or_default())?;
        map.serialize_entry("source_acquisitions", sections.source_acquisitions().unwrap_or_default())?;
        map.serialize_entry("performance_counters", sections.performance_counters().unwrap_or_default())?;
        map.serialize_entry("change_capture", &ChangeCapture(sections))?;
        for section in sections.iter() {
            match section {
                ReportSection::Generic(_) => {}
                ReportSection::Jobs(value) => map.serialize_entry("job_section", value)?,
                ReportSection::Shared { detail, .. } => match detail {
                    SharedDetail::SourceAcquisitions(_) => {}
                    SharedDetail::JobHistory(report) => map.serialize_entry("jobs", report)?,
                    other => map.serialize_entry(other.id(), &other.body())?,
                },
                ReportSection::Native { detail, .. } => match detail {
                    NativeDetail::Cdc(_)
                    | NativeDetail::ChangeFeed(_)
                    | NativeDetail::IndexedViews(_)
                    | NativeDetail::IndexConfiguration(_)
                    | NativeDetail::PerformanceCounters(_) => {}
                    other => map.serialize_entry(other.id(), &other.body())?,
                },
                ReportSection::Engine { detail, .. } => map.serialize_entry(detail.id(), &ReportBody(detail))?,
            }
        }
        map.end()
    }
}

struct ChangeCapture<'a>(&'a SectionSet);

impl Serialize for ChangeCapture<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        if let Some(reports) = self.0.cdc() {
            map.serialize_entry("cdc", reports)?;
        }
        if let Some(reports) = self.0.change_feed() {
            map.serialize_entry("change_feed", reports)?;
        }
        map.end()
    }
}
