//! Tell the Warehouse which sections of labels and values its archive can be read as, and which reports only one
//! engine has. Only their engine knows that.
use super::{Analysis, ArchivedReport, ArchivedSection};
use culprit_core::{EngineReportKind, analysis::labelled::labelled, telemetry::NativeDataset};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_mssql_portable::capture::LabelledSection;
use std::sync::LazyLock;

/// Everything that an archived capture can be explained as.
pub fn archive_analyses() -> &'static [Analysis] {
    static ALL: LazyLock<Vec<Analysis>> = LazyLock::new(|| {
        let sections = LabelledSection::ALL.iter().filter_map(|&section| archived(section)).map(Analysis::Section);
        let reports = EngineReportKind::all().filter_map(archived_as).map(Analysis::Report);
        Analysis::OWN.iter().copied().chain(sections).chain(reports).collect()
    });
    &ALL
}

/// The section behind a name that the archive was asked for.
pub(crate) fn archived_section(asked: ArchivedSection) -> Option<LabelledSection> {
    LabelledSection::ALL.iter().copied().find(|&section| archived(section) == Some(asked))
}

/// The report behind a name that the archive was asked for.
pub(crate) fn archived_report(asked: ArchivedReport) -> Option<EngineReportKind> {
    EngineReportKind::all().find(|&kind| archived_as(kind) == Some(asked))
}

fn archived_as(kind: EngineReportKind) -> Option<ArchivedReport> {
    let saved = kind.saved()?;
    Some(ArchivedReport { name: saved.archive?, family: EvidenceFamily::from_stream(saved.dataset.stream())? })
}

fn archived(section: LabelledSection) -> Option<ArchivedSection> {
    let owner = labelled(section);
    let dataset = owner.dataset.try_map_native(|native| Some(NativeDataset::Mssql(native)))?;
    Some(ArchivedSection { name: owner.archive.name()?, family: EvidenceFamily::from_stream(dataset.stream())? })
}
