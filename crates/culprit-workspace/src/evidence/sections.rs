//! Tell the Warehouse which reports of only one engine its archive can be read as. Only their engine knows that.
use super::{Analysis, ArchivedReport};
use culprit_core::EngineReportKind;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_protocol::TelemetryStream;
use std::sync::LazyLock;

/// Everything that an archived capture can be explained as.
pub fn archive_analyses() -> &'static [Analysis] {
    static ALL: LazyLock<Vec<Analysis>> = LazyLock::new(|| {
        let reports = EngineReportKind::of_captures().filter_map(archived_as).map(Analysis::Report);
        Analysis::OWN.iter().copied().chain(reports).collect()
    });
    &ALL
}

/// Resolve an advertised archive analysis by its public name.
pub fn archive_analysis_named(name: &str) -> Option<Analysis> {
    archive_analyses().iter().copied().find(|analysis| analysis.name() == name)
}

/// The report behind a name that the archive was asked for.
pub(crate) fn archived_report(asked: ArchivedReport) -> Option<EngineReportKind> {
    EngineReportKind::of_captures().find(|&kind| archived_as(kind) == Some(asked))
}

fn archived_as(kind: EngineReportKind) -> Option<ArchivedReport> {
    let name = kind.archive().name()?;
    if kind.history().is_some() {
        return Some(ArchivedReport { name, family: EvidenceFamily::ResourceSamples, primary: None });
    }
    if let Some(qh) = kind.query_history() {
        let family = match qh.stream {
            TelemetryStream::QueryWaits => EvidenceFamily::QueryWaits,
            TelemetryStream::QueryRuntime => EvidenceFamily::QueryRuntime,
            _ => return None,
        };
        return Some(ArchivedReport { name, family, primary: qh.related });
    }
    let saved = kind.saved()?;
    let mut families = saved.datasets.iter().map(|dataset| EvidenceFamily::from_stream(dataset.stream()));
    let family = families.next()??;
    // One request opens one family. Datasets of two families would need two reports.
    families.all(|other| other == Some(family)).then_some(ArchivedReport { name, family, primary: saved.related })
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
            assert_eq!(archive_analysis_named(analysis.name()), Some(analysis));
        }
        for kind in EngineReportKind::of_captures().filter(|kind| kind.archive() != Archive::NoRoute) {
            assert_eq!(archived_as(kind).and_then(archived_report), Some(kind), "{kind:?} has a name and no way to it");
        }
    }

    #[test]
    fn a_report_with_a_name_that_is_taken_is_not_found_again() {
        let taken = Analysis::OWN[0].name();
        let planted = Analysis::Report(ArchivedReport { name: taken, family: EvidenceFamily::ALL[0], primary: None });
        let all = [archive_analyses(), &[planted]].concat();
        assert_ne!(found(&all, planted), Some(planted));
    }
}
