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
        let reports = EngineReportKind::of_captures().filter_map(archived_as).map(Analysis::Report);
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
    EngineReportKind::of_captures().find(|&kind| archived_as(kind) == Some(asked))
}

fn archived_as(kind: EngineReportKind) -> Option<ArchivedReport> {
    let name = kind.archive().name()?;
    if kind.history().is_some() {
        return Some(ArchivedReport { name, family: EvidenceFamily::ResourceSamples });
    }
    let saved = kind.saved()?;
    let mut families = saved.datasets.iter().map(|dataset| EvidenceFamily::from_stream(dataset.stream()));
    let family = families.next()??;
    // One request opens one family. Datasets of two families would need two reports.
    families.all(|other| other == Some(family)).then_some(ArchivedReport { name, family })
}

fn archived(section: LabelledSection) -> Option<ArchivedSection> {
    let owner = labelled(section);
    let dataset = owner.dataset.try_map_native(|native| Some(NativeDataset::Mssql(native)))?;
    Some(ArchivedSection { name: owner.archive.name()?, family: EvidenceFamily::from_stream(dataset.stream())? })
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::saved_report::Archive;

    /// Whoever asks for a name gets the first analysis that has it, so a second one would never be asked.
    fn found(among: &[Analysis], asked: Analysis) -> Option<Analysis> {
        among.iter().copied().find(|analysis| analysis.name() == asked.name())
    }

    #[test]
    fn every_analysis_of_an_archive_is_found_again_by_its_name() {
        for &analysis in archive_analyses() {
            assert_eq!(found(archive_analyses(), analysis), Some(analysis), "{} names two", analysis.name());
        }
        for kind in EngineReportKind::of_captures().filter(|kind| kind.archive() != Archive::NoRoute) {
            assert_eq!(archived_as(kind).and_then(archived_report), Some(kind), "{kind:?} has a name and no way to it");
        }
    }

    #[test]
    fn a_report_with_a_name_that_is_taken_is_not_found_again() {
        let taken = Analysis::OWN[0].name();
        let planted = Analysis::Report(ArchivedReport { name: taken, family: EvidenceFamily::ALL[0] });
        let all = [archive_analyses(), &[planted]].concat();
        assert_ne!(found(&all, planted), Some(planted));
    }
}
