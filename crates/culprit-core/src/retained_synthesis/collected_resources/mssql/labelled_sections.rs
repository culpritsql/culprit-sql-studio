//! One archived capture explained by the section of labels and values that the reader asked for.

use super::super::{EvidenceCapture, Result, admit_selected, invalid, selected_report};
use crate::{
    LocalSnapshotReport,
    analysis::labelled::{SectionRow, explain_recorded, sources},
    collected_resource_analysis::CollectedResourceAnalysis,
    local_capture_analysis::mssql::{MssqlSnapshotReport, section_datasets},
    telemetry::{CollectionDescription, TelemetryRecord},
};
use culprit_evidence::original_projection::state::reports::invalid_receipt;
use culprit_model::{GenericSection, Roster, locate_error};
use culprit_mssql::labelled::{Explain, labelled};
use culprit_mssql_portable::capture::LabelledSection;
use culprit_protocol::{DatasetFields, captured_snapshot::CapturedPopulation, settings::SettingObservation};

pub fn labelled_section_in(
    capture: &EvidenceCapture,
    roster: &Roster,
    section: LabelledSection,
) -> Result<CollectedResourceAnalysis<Box<GenericSection>>> {
    let owner = labelled(section);
    match (owner.explain, owner.dataset) {
        (Explain::Declared, _) => {
            admit(capture, roster)?;
            match selected_report(capture)? {
                LocalSnapshotReport::Mssql(MssqlSnapshotReport::Section { section: read, report })
                    if read == section =>
                {
                    Ok(capture.with_report(report))
                }
                _ => Err(locate_error!(invalid())),
            }
        }
        (Explain::Rows(_), DatasetFields::Settings) => recorded::<SettingObservation>(capture, roster, section),
        (Explain::Rows(_), _) => recorded::<crate::Observation>(capture, roster, section),
    }
}

fn recorded<Row: SectionRow>(
    capture: &EvidenceCapture,
    roster: &Roster,
    section: LabelledSection,
) -> Result<CollectedResourceAnalysis<Box<GenericSection>>>
where
    CollectionDescription: CapturedPopulation<Row, Record = TelemetryRecord>,
{
    capture.snapshot_report::<Row, _>(section_datasets(section), sources(section), |rows| {
        admit(capture, roster)?;
        // A capture that never read this source doesn't have the section. That is no damage.
        rows.selected(labelled(section).decl.source)?;
        explain_recorded(section, rows).map(Box::new).map_err(invalid_receipt)
    })
}

fn admit(capture: &EvidenceCapture, roster: &Roster) -> Result<()> {
    roster.require(&capture.source().target.engine())?;
    admit_selected(capture, roster)
}
