//! Pure interpretation and wording for closed PostgreSQL transaction-metadata answers.
use super::{
    POSTGRES_TRANSACTION_METADATA_SOURCE, PostgresSlruChange, PostgresSlruChangeGap, PostgresSlruKind,
    PostgresTransactionMetadata, SlruEndpoint, TransactionActor, TransactionMetadataAnswer, TransactionMetadataWait,
    invalid,
};
use crate::retention::RetentionObservation;
use culprit_model::i18n::ReportText;
use culprit_model::{
    MeasurementScope, NativeActivityIdentity, ObservationBounds, Result, SourceState, identity::BlockingRequestState,
    locate_error, resources::CleanupHorizon,
};
use culprit_model::{i18n::Message, message};
use culprit_protocol::NativeRecordIdentity;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TransactionMetadataReport {
    pub mechanism: TransactionMetadataWait,
    pub source_state: SourceState,
    pub summary: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
    pub observed_overflows: Vec<NativeActivityIdentity>,
    pub slru_changes: Vec<PostgresSlruChange>,
    pub observed_xmin_sources: Vec<RetentionObservation>,
    pub limitations: Vec<String>,
    /// Catalog messages whose render is `limitations`. Absent on older rows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitation_messages: Vec<culprit_model::i18n::Message>,
}

impl TransactionMetadataReport {
    fn push_limit(&mut self, message: culprit_model::i18n::Message) {
        self.limitations.push(message.render());
        self.limitation_messages.push(message);
    }
}

pub fn explain<Actor: TransactionActor>(
    answer: &TransactionMetadataAnswer,
    point: Option<&PostgresTransactionMetadata<Actor>>,
    originals: &[SlruEndpoint<'_>],
) -> Result<TransactionMetadataReport> {
    if !answer.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let (summary, investigation) = match answer.mechanism {
        TransactionMetadataWait::Subtransaction => (
            ReportText::from(message!("view.transaction_metadata.subtransaction.mechanism")),
            ReportText::from(message!("view.transaction_metadata.subtransaction.action")),
        ),
        TransactionMetadataWait::MultiXact => (
            ReportText::from(message!("view.transaction_metadata.multixact.mechanism")),
            ReportText::from(message!("view.transaction_metadata.multixact.action")),
        ),
    };
    let mut report = TransactionMetadataReport {
        mechanism: answer.mechanism,
        source_state: answer.source_state,
        summary,
        investigation,
        verify: ReportText::from(message!("view.transaction_metadata.verify")),
        observed_overflows: vec![],
        slru_changes: Vec::new(),
        observed_xmin_sources: vec![],
        limitations: vec![],
        limitation_messages: vec![],
    };
    report.push_limit(culprit_model::message!("view.transaction_metadata.limit.scope"));
    report.push_limit(culprit_model::message!("view.transaction_metadata.limit.cause"));
    report.push_limit(culprit_model::message!("view.transaction_metadata.limit.savepoints"));
    report.push_limit(culprit_model::message!("view.transaction_metadata.limit.xmin"));
    report.push_limit(culprit_model::message!("view.transaction_metadata.limit.multixact"));
    if answer.source_state == SourceState::Partial {
        report.push_limit(culprit_model::message!("view.transaction_metadata.limit.partial"));
    }
    let Some(point) = point else {
        report.slru_changes = SlruEndpoint::compare(answer, &[])?;
        append_slru_words(&mut report);
        report.push_limit(culprit_model::message!("view.transaction_metadata.limit.unavailable"));
        return Ok(report);
    };
    let Some(reference) = &answer.observation else {
        return Err(locate_error!(invalid()));
    };
    let NativeRecordIdentity::Activity(key) = &answer.basis.native_key else {
        return Err(locate_error!(invalid()));
    };
    let expected =
        NativeRecordIdentity::Operational { source: POSTGRES_TRANSACTION_METADATA_SOURCE.into(), key: point.key()? };
    if !point.matches_execution(&answer.result_context)
        || reference.native_key != expected
        || point.focus != *key
        || answer.request_end != Some(point.request_end)
    {
        return Err(locate_error!(invalid()));
    }
    let overflows = point.overflowed_backends();
    if overflows != answer.overflowed_backends {
        return Err(locate_error!(invalid()));
    }
    report.observed_overflows = overflows;
    report.observed_xmin_sources = point.retention.oldest_observed(CleanupHorizon::Data).into_iter().cloned().collect();
    if point.request_end != BlockingRequestState::SameStatement {
        report.push_limit(culprit_model::message!("view.transaction_metadata.limit.focus"));
    }
    if point.caches.iter().any(|cache| cache.overflowed.is_none())
        || point.slrus.iter().any(|row| {
            row.stats_reset.is_none()
                || [
                    &row.blocks_zeroed,
                    &row.blocks_hit,
                    &row.blocks_read,
                    &row.blocks_written,
                    &row.blocks_exists,
                    &row.flushes,
                    &row.truncates,
                ]
                .into_iter()
                .any(Option::is_none)
        })
    {
        report.push_limit(culprit_model::message!("view.transaction_metadata.limit.null"));
    }
    if point.slrus.iter().any(|row| {
        row.stats_reset.as_deref().is_some_and(|reset| ObservationBounds::new(reset, &row.observed_at).is_none())
    }) {
        report.push_limit(culprit_model::message!("view.transaction_metadata.limit.reset_clock"));
    }
    if !point.retention.is_horizon_complete(CleanupHorizon::Data) {
        report.push_limit(culprit_model::message!("view.transaction_metadata.limit.horizon"));
    }
    let mut retainers = Vec::new();
    for holder in &report.observed_xmin_sources {
        for horizon in holder.horizons.iter().filter(|horizon| horizon.protects.contains(&CleanupHorizon::Data)) {
            retainers.push(culprit_model::message!(
                "view.transaction_metadata.retainer",
                scope = culprit_model::i18n::MessageValue::keyword(if holder.scope == MeasurementScope::Server {
                    "server"
                } else {
                    "database"
                }),
                source = holder.source.as_str(),
                name = holder.name.as_str(),
                field = horizon.native_name.as_str(),
                value = culprit_model::i18n::MessageValue::Digits(horizon.native_value.as_str().to_string()),
                at = culprit_model::i18n::MessageValue::Timestamp(holder.observed_at.as_str().to_string())
            ));
        }
    }
    for message in retainers {
        report.push_limit(message);
    }
    if report.observed_xmin_sources.iter().any(|holder| point.xmin_retaining_session(holder).is_some()) {
        report.investigation = Message::sequence(
            vec![report.investigation.message(), message!("view.transaction_metadata.xmin_session.action")],
            "\n\n",
        )
        .into();
        report.verify = Message::sequence(
            vec![report.verify.message(), message!("view.transaction_metadata.xmin_session.verify")],
            "\n\n",
        )
        .into();
    }
    report.slru_changes = SlruEndpoint::compare(answer, originals)?;
    append_slru_words(&mut report);
    Ok(report)
}

fn append_slru_words(report: &mut TransactionMetadataReport) {
    if !report.slru_changes.iter().any(|change| matches!(change, PostgresSlruChange::Observed { .. })) {
        report.push_limit(culprit_model::message!("view.transaction_metadata.limit.counters"));
    }
    let mut slru_lines = Vec::new();
    for change in &report.slru_changes {
        match change {
            PostgresSlruChange::Unavailable { kind, reason } => slru_lines.push(culprit_model::message!(
                "view.transaction_metadata.slru.unavailable",
                family = family(*kind),
                reason = culprit_model::i18n::MessageValue::keyword(gap(*reason))
            )),
            PostgresSlruChange::Observed {
                native_name, observed_from, observed_until, stats_reset, counters, ..
            } => {
                for counter in counters {
                    if let Some(change) = counter.change.as_ref().filter(|change| change.as_str() != "0") {
                        slru_lines.push(culprit_model::message!(
                            "view.transaction_metadata.slru.change",
                            name = native_name.as_str(),
                            counter = counter.native_name.as_str(),
                            change = culprit_model::i18n::MessageValue::Digits(change.as_str().to_string()),
                            from = culprit_model::i18n::MessageValue::Timestamp(observed_from.as_str().to_string()),
                            until = culprit_model::i18n::MessageValue::Timestamp(observed_until.as_str().to_string()),
                            reset = culprit_model::i18n::MessageValue::Timestamp(stats_reset.as_str().to_string())
                        ));
                    }
                }
                if counters.iter().all(|counter| counter.change.as_deref() == Some("0")) {
                    slru_lines.push(culprit_model::message!(
                        "view.transaction_metadata.slru.zero",
                        name = native_name.as_str(),
                        from = culprit_model::i18n::MessageValue::Timestamp(observed_from.as_str().to_string()),
                        until = culprit_model::i18n::MessageValue::Timestamp(observed_until.as_str().to_string())
                    ));
                }
                if counters.iter().any(|counter| counter.change.is_none()) {
                    slru_lines.push(culprit_model::message!(
                        "view.transaction_metadata.slru.fields",
                        name = native_name.as_str()
                    ));
                }
            }
        }
    }
    for message in slru_lines {
        report.push_limit(message);
    }
    if report.slru_changes.iter().any(|change| matches!(change, PostgresSlruChange::Observed { .. })) {
        report.push_limit(culprit_model::message!("view.transaction_metadata.slru.scope"));
    }
    if report.slru_changes.iter().any(|change| {
        matches!(
            change,
            PostgresSlruChange::Observed { before_state: SourceState::Partial, .. }
                | PostgresSlruChange::Observed { after_state: SourceState::Partial, .. }
        )
    }) {
        report.push_limit(culprit_model::message!("view.transaction_metadata.slru.partial"));
    }
}

fn family(kind: PostgresSlruKind) -> &'static str {
    match kind {
        PostgresSlruKind::Subtransaction => "Subtrans",
        PostgresSlruKind::MultiXactMember => "MultiXactMember",
        PostgresSlruKind::MultiXactOffset => "MultiXactOffset",
    }
}

fn gap(gap: PostgresSlruChangeGap) -> &'static str {
    use PostgresSlruChangeGap::*;
    match gap {
        MissingPoint => "missing",
        AmbiguousPoint => "ambiguous",
        UnreadBody => "unread",
        IncompatibleOwner => "owner",
        RoleChanged => "role",
        UnorderedClocks => "order",
        UnknownReset => "unknown-reset",
        ResetChanged => "reset-changed",
        ResetClock => "reset-clock",
    }
}
