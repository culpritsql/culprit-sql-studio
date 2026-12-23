//! Tell the Warehouse which sections of labels and values its archive can be read as. Only their engine knows that.
use super::{Analysis, ArchivedSection};
use culprit_core::{analysis::labelled::labelled, telemetry::NativeDataset};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_mssql_portable::capture::LabelledSection;
use std::sync::LazyLock;

/// Everything that an archived capture can be explained as.
pub fn archive_analyses() -> &'static [Analysis] {
    static ALL: LazyLock<Vec<Analysis>> = LazyLock::new(|| {
        let sections = LabelledSection::ALL.iter().filter_map(|&section| archived(section)).map(Analysis::Section);
        Analysis::OWN.iter().copied().chain(sections).collect()
    });
    &ALL
}

/// The section behind a name that the archive was asked for.
pub(crate) fn archived_section(asked: ArchivedSection) -> Option<LabelledSection> {
    LabelledSection::ALL.iter().copied().find(|&section| archived(section) == Some(asked))
}

fn archived(section: LabelledSection) -> Option<ArchivedSection> {
    let owner = labelled(section);
    let dataset = owner.dataset.try_map_native(|native| Some(NativeDataset::Mssql(native)))?;
    Some(ArchivedSection { name: owner.archive.name()?, family: EvidenceFamily::from_stream(dataset.stream())? })
}
