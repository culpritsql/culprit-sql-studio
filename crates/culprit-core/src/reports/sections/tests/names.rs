//! A saved report, an argument and an answer find a section by its name alone. So a name belongs to one section, over
//! all engines.
use super::super::{EngineReport, NativeDetail, SharedDetail};
use crate::{EngineReportKind, LocalCaptureAnalysisKind};
use culprit_check_kit::own_reports::OwnReport;
use std::collections::BTreeSet;

fn sections() -> Vec<&'static str> {
    let roster = culprit_portable_roster::builtin_roster();
    let owners = roster.engines().map(|engine| crate::engines::native_spec_for_id(&engine.id()));
    let labelled = owners.flat_map(|owner| owner.sections().generic_sections()).map(|section| section.id);
    let typed = [SharedDetail::IDS, NativeDetail::IDS].concat();
    [culprit_check_kit::sections::JOBS_SECTION_ID]
        .into_iter()
        .chain(typed)
        .chain(labelled)
        .chain(EngineReport::ids())
        .collect()
}

fn taken_twice(names: &[&'static str]) -> Option<&'static str> {
    let mut seen = BTreeSet::new();
    names.iter().copied().find(|name| !seen.insert(*name))
}

#[test]
fn no_engine_gives_its_report_a_name_that_another_section_has() {
    let sections = sections();
    assert_eq!(taken_twice(&sections), None, "an engine's report needs a name of its own");
    // A second engine's report under any of these names has to be noticed, whichever kind of section has it.
    for &name in &sections {
        assert_eq!(taken_twice(&[sections.as_slice(), &[name]].concat()), Some(name));
    }
}

#[test]
fn every_report_of_an_engine_is_read_again_by_the_name_that_it_is_written_with() {
    let kinds = EngineReportKind::all().collect::<Vec<_>>();
    let names = kinds.iter().map(|kind| serde_json::to_value(kind).unwrap()).collect::<Vec<_>>();
    assert_eq!(names, EngineReport::ids().collect::<Vec<_>>(), "the kind and the section have the same name");
    for (kind, name) in kinds.iter().zip(names) {
        assert_eq!(
            serde_json::from_value::<EngineReportKind>(name.clone()).unwrap(),
            *kind,
            "{name} names two reports"
        );
    }
}

/// The first analysis that knows a name gets it, so a second one with the same name would never be asked.
#[test]
fn every_analysis_of_a_capture_is_read_again_by_the_name_that_it_is_written_with() {
    for analysis in LocalCaptureAnalysisKind::all() {
        let name = serde_json::to_value(analysis).unwrap();
        assert_eq!(
            serde_json::from_value::<LocalCaptureAnalysisKind>(name.clone()).unwrap(),
            analysis,
            "{name} names two"
        );
    }
}
