//! One pure interpretation of original native Galera configuration and status; no database health grading.
use super::{MemberRead, MemberRow};
use crate::galera::{MARIADB_GALERA_SOURCE, MariadbGaleraMetadata, MariadbGaleraPoint, describes_population};
use culprit_check_kit::replication::MemberReportView;
use culprit_model::replication::{ReplicationEntry, ReplicationField, ReplicationFieldGroup};
use culprit_model::{
    LocalizedText, MeasurementScope, Result, SourceOutcome, SourceState, format, key, locate_error, t,
};
use culprit_protocol::CollectionStop;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.galera.title"));

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct GaleraReport {
    pub original: Option<GaleraOrigin>,
    pub sources: Vec<SourceOutcome>,
    pub read_complete: bool,
    pub native_rows: Option<u32>,
    pub observed_rows: u32,
    pub presented_rows: u32,
    pub entries_limited: bool,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<ReplicationEntry>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct GaleraOrigin {
    pub context: culprit_protocol::NativeReadContext,
    pub metadata: MariadbGaleraMetadata,
}
pub fn explain(evidence: MemberRead<'_, MariadbGaleraMetadata, MariadbGaleraPoint>) -> Result<GaleraReport> {
    if !describes_population(evidence.native_rows, evidence.sources)
        || evidence.observations.len() > evidence.native_rows as usize
        || evidence.read_complete && evidence.observations.len() != evidence.native_rows as usize
    {
        return Err(locate_error!(invalid()));
    }
    let coverage = &evidence.sources[0];
    if !coverage.is_valid() || !evidence.metadata.admits(&evidence.context, coverage) {
        return Err(locate_error!(invalid()));
    }
    let mut entries = Vec::new();
    for row in evidence.observations {
        if row.source != MARIADB_GALERA_SOURCE
            || row.key != row.point.key()?
            || !row.point.matches_capture(&evidence.context, evidence.metadata, coverage)
        {
            return Err(locate_error!(invalid()));
        }
        entries.push(entry(row, row.point));
    }
    let reason = if let Some(stop) = coverage.stopped {
        Some(stop.message())
    } else if coverage.error_code == Some(culprit_model::ErrorCode::PermissionDenied) {
        Some(culprit_model::message!("view.galera.denied"))
    } else if coverage.error_code == Some(culprit_model::ErrorCode::Unsupported) {
        Some(culprit_model::message!("view.galera.unsupported"))
    } else if coverage.error_code.is_some() {
        Some(culprit_model::message!("view.galera.unavailable"))
    } else if !evidence.read_complete || coverage.state == SourceState::Partial {
        Some(culprit_model::message!("view.galera.partial"))
    } else {
        None
    };
    let source = SourceOutcome {
        source: coverage.source_id()?,
        state: if !evidence.read_complete && matches!(coverage.state, SourceState::Collected | SourceState::Empty) {
            SourceState::Partial
        } else {
            coverage.state
        },
        reason: reason.map(LocalizedText::new),
    };
    let mut limitations = limitations();
    if !evidence.read_complete || coverage.state == SourceState::Partial {
        limitations.push(t!("view.galera.partial"));
    }
    Ok(GaleraReport {
        original: Some(GaleraOrigin { context: evidence.context, metadata: evidence.metadata.clone() }),
        sources: vec![source],
        read_complete: evidence.read_complete,
        native_rows: Some(evidence.native_rows),
        observed_rows: evidence.observations.len() as u32,
        presented_rows: entries.len() as u32,
        entries_limited: false,
        title: REPORT_TITLE.display(),
        summary: if evidence.metadata.enabled == Some(false) {
            t!("view.galera.disabled")
        } else if entries.is_empty() {
            t!("view.galera.no_status")
        } else {
            t!("view.galera.summary")
        },
        limitations,
        entries,
    })
}
fn entry(row: &MemberRow<'_, MariadbGaleraPoint>, point: &MariadbGaleraPoint) -> ReplicationEntry {
    ReplicationEntry {
        reference: row.reference(),
        scope: MeasurementScope::Server,
        conditions: Vec::new(),
        title: t!("view.galera.node_title"),
        explanation: culprit_model::message!("view.galera.node_context").into(),
        fields: vec![
            text(point, "wsrep_ready", key!("view.galera.ready"), point.ready.map(boolean).as_deref()),
            text(point, "wsrep_connected", key!("view.galera.connected"), point.connected.map(boolean).as_deref()),
            text(point, "wsrep_cluster_status", key!("view.galera.component"), point.component_status.as_deref()),
            quantity(point, "wsrep_local_state", key!("view.galera.state"), point.local_state.as_deref()),
            text(
                point,
                "wsrep_local_state_comment",
                key!("view.galera.state_comment"),
                point.local_state_comment.as_deref(),
            ),
            quantity(point, "wsrep_cluster_size", key!("view.galera.cluster_size"), point.cluster_size.as_deref()),
            text(
                point,
                "wsrep_cluster_state_uuid",
                key!("view.galera.cluster_uuid"),
                point.cluster_state_uuid.as_deref(),
            ),
            text(point, "wsrep_local_state_uuid", key!("view.galera.local_uuid"), point.local_state_uuid.as_deref()),
            text(point, "wsrep_gcomm_uuid", key!("view.galera.node_uuid"), point.node_uuid.as_deref()),
        ],
        groups: vec![
            ReplicationFieldGroup {
                title: t!("view.galera.queues"),
                fields: vec![
                    quantity(
                        point,
                        "wsrep_local_recv_queue",
                        key!("view.galera.receive_queue"),
                        point.receive_queue.as_deref(),
                    ),
                    quantity(
                        point,
                        "wsrep_local_send_queue",
                        key!("view.galera.send_queue"),
                        point.send_queue.as_deref(),
                    ),
                ],
            },
            ReplicationFieldGroup {
                title: t!("view.galera.totals"),
                fields: vec![
                    quantity(
                        point,
                        "wsrep_local_cert_failures",
                        key!("view.galera.certification_failures"),
                        point.certification_failures.as_deref(),
                    ),
                    quantity(
                        point,
                        "wsrep_local_bf_aborts",
                        key!("view.galera.applier_aborts"),
                        point.applier_aborts.as_deref(),
                    ),
                    quantity(point, "wsrep_local_replays", key!("view.galera.replays"), point.replays.as_deref()),
                    quantity(point, "wsrep_local_commits", key!("view.galera.commits"), point.local_commits.as_deref()),
                    quantity(
                        point,
                        "wsrep_flow_control_paused_ns",
                        key!("view.galera.paused_ns"),
                        point.paused_nanoseconds.as_deref(),
                    ),
                    quantity(
                        point,
                        "wsrep_flow_control_paused",
                        key!("view.galera.paused_fraction"),
                        point.paused_fraction.as_deref(),
                    ),
                ],
            },
        ],
        session: None,
        unresolved_session_id: None,
        investigation: t!("view.galera.investigation"),
        verify: t!("view.galera.verify"),
    }
}
fn text(point: &MariadbGaleraPoint, native: &str, label: &'static str, value: Option<&str>) -> ReplicationField {
    ReplicationField {
        key: native.into(),
        label: culprit_model::i18n::t(label, &[]),
        value: if point.has(native) { value.map(str::to_owned) } else { Some(t!("view.galera.variable_absent")) },
    }
}
fn quantity(point: &MariadbGaleraPoint, native: &str, label: &'static str, value: Option<&str>) -> ReplicationField {
    let mut field = text(point, native, label, value);
    if let Some(value) = value {
        field.value = Some(format::digits(value.to_owned()));
    }
    field
}
fn boolean(value: bool) -> String {
    if value { t!("view.galera.on") } else { t!("view.galera.off") }
}
fn limitations() -> Vec<String> {
    vec![t!("view.galera.scope"), t!("view.galera.reset"), t!("view.galera.non_atomic"), t!("view.galera.unknown")]
}
pub fn invalid_original() -> culprit_model::i18n::Message {
    culprit_model::message!("view.galera.invalid")
}

pub fn presentation_limited(shown: usize, total: usize) -> culprit_model::i18n::Message {
    culprit_model::message!(
        "view.galera.presentation_limited",
        shown = culprit_model::i18n::MessageValue::Digits(shown.to_string()),
        total = culprit_model::i18n::MessageValue::Digits(total.to_string())
    )
}

pub fn unavailable(reason: &culprit_model::i18n::Message) -> GaleraReport {
    let reason_text = reason.render();
    let mut limitations = limitations();
    limitations.push(reason_text.clone());
    GaleraReport {
        original: None,
        sources: vec![SourceOutcome {
            source: culprit_model::SourceId::parse(MARIADB_GALERA_SOURCE).expect("a valid source identifier"),
            state: SourceState::Unavailable,
            reason: Some(LocalizedText::new(reason.clone())),
        }],
        read_complete: false,
        native_rows: None,
        observed_rows: 0,
        presented_rows: 0,
        entries_limited: false,
        title: REPORT_TITLE.display(),
        summary: t!("view.galera.no_status"),
        limitations,
        entries: Vec::new(),
    }
}
fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

impl GaleraReport {
    pub fn public_view(&self) -> MemberReportView<'_> {
        MemberReportView {
            title: &self.title,
            summary: &self.summary,
            sources: &self.sources,
            limitations: &self.limitations,
            original_read_bounds: self
                .original
                .as_ref()
                .map(|original| (original.context.observed_from.as_str(), original.context.observed_until.as_str())),
            read_complete: self.read_complete,
            native_rows: self.native_rows,
            observed_rows: self.observed_rows,
            entries_limited: self.entries_limited,
            entries: &self.entries,
            public_fields: &[
                "wsrep_ready",
                "wsrep_connected",
                "wsrep_cluster_status",
                "wsrep_local_state",
                "wsrep_local_state_comment",
                "wsrep_cluster_size",
            ],
            compact_only_fields: &[],
            public_group_fields: &[
                "wsrep_local_recv_queue",
                "wsrep_local_send_queue",
                "wsrep_local_cert_failures",
                "wsrep_local_bf_aborts",
                "wsrep_local_replays",
                "wsrep_local_commits",
                "wsrep_flow_control_paused_ns",
                "wsrep_flow_control_paused",
            ],
        }
    }
}
