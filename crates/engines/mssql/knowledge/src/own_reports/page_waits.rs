//! Requests that wait for a page. A scan has no recorded activity that could name the incident they belong to.
use super::{MssqlReport, explained};
use crate::{
    facts::{
        MssqlFact,
        scan::{self, OwnScan, RequestOf, SourceOf},
        snapshot::{FactIn, OwnSource, RequestIn},
    },
    presentation::page_waits::wire,
    request_work::page_waits::{
        focus::page_fits_source,
        report::{
            PageWaitReport,
            activity::{PageActivity, PageWaitActivityEvidence, check_captured_scope},
            explain_observations,
        },
    },
};
use culprit_check_kit::{
    own_reports::{Explained, ReportContext},
    presentation::statement::code_note,
};
use culprit_model::{
    Error, Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error, message, t,
};
use culprit_protocol::{
    activity::{ActivityFocusSource, ActivityFrameSource},
    own_focus::BuildsOn,
    own_rows::{HostRow, StoredRow},
    saved_report::{OwnCompanions, OwnRead},
};
use serde_json::{Value, json};

const PARTICIPANT_ENTRIES: usize = 5;

pub fn scanned<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport> {
    let made = scan::page_waits(scan).and_then(|read| {
        let report = if read.is_valid_for_database(&context.server.database) {
            let rows: Vec<_> = read.observations.iter().collect();
            let activity: Option<PageActivity<'_, RequestOf<Scan>, SourceOf<Scan>>> = None;
            explain_observations(&rows, context.source(&read.source), activity)
        } else {
            Err(Error::invalid(t!("view.page_waits.invalid_capture")))
        };
        explained(&read.source, message!("view.page_waits.invalid_capture"), report)
    });
    Explained::from(made).map(|report| MssqlReport::PageWaits(Box::new(report)))
}

pub(super) fn saved<Source, Row>(
    read: &OwnRead<'_, FactIn<Row>, Source>,
    companions: &OwnCompanions<'_, FactIn<Row>, Source, RequestIn<Row>>,
) -> Result<MssqlReport>
where
    Source: OwnSource<Row = Row> + ActivityFocusSource + ActivityFrameSource<RequestIn<Row>>,
    Source::Record: From<RequestIn<Row>>,
    Row: HostRow<Source = Source>,
    RequestIn<Row>: Clone + PartialEq,
{
    let integrity = || locate_error!(DeliveryProblem::Integrity.error());
    if read.execution.is_some() {
        return Err(integrity());
    }
    let description = read.description.ok_or_else(integrity)?;
    let focused = check_captured_scope(description)?;
    if let Some((parent_capture, _)) = companions.activity {
        if parent_capture.capture == read.capture.capture {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let original = read
            .scope
            .and_then(BuildsOn::built_from)
            .map(|built| built.poll)
            .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
        if !original.is_valid() || parent_capture != &original {
            return Err(integrity());
        }
    }
    let observations = read
        .rows
        .iter()
        .map(|row| match row.own()? {
            MssqlFact::PageWait(observation)
                if StoredRow::is_valid(row)
                    && row.sample.is_plain()
                    && page_fits_source(observation, description)
                    && focused.is_none_or(|result| result.accepts_observation(observation)) =>
            {
                Ok(observation.as_ref())
            }
            _ => Err(integrity()),
        })
        .collect::<Result<Vec<_>>>()?;
    let outcome = read.only_outcome()?;
    let participation = companions.activity.map(|(_, frame)| PageWaitActivityEvidence::from_frame(description, frame));
    let verified = participation
        .map(|evidence| evidence.admit(&observations).map(|lookup| (lookup, evidence.frame())))
        .transpose()?;
    let access = companions.require_access()?;
    access.require_owner(read.context.target.engine())?;
    let activity = if let Some((lookup, frame)) = verified {
        access.require_owner(frame.source().target_partition().0.engine())?;
        Some(PageActivity { lookup, frame, grammar: access.grammar() })
    } else {
        None
    };
    let report = explain_observations(&observations, Some(&outcome), activity)?;
    Ok(MssqlReport::PageWaits(Box::new(report)))
}

pub fn text(report: &PageWaitReport) -> String {
    crate::presentation::page_waits(report, code_note)
}

pub fn shown(pages: &PageWaitReport, policy: SqlDisclosure) -> Value {
    json!({
        "title": pages.title,
        "summary": pages.summary,
        "source_state": pages.source_state,
        "source_reason": pages.source_reason.as_ref().and_then(|reason| policy.sentence(reason.localized())),
        "recorded_incident": pages.recorded_incident.as_ref().map(|incident| wire::recorded_incident(incident, policy)),
        "entries_retained": pages.entries.len(),
        "entries": pages.entries.iter().take(PARTICIPANT_ENTRIES).map(|entry| wire::entry(entry, policy)).collect::<Vec<_>>(),
        "limitations": pages.limitations,
    })
}
