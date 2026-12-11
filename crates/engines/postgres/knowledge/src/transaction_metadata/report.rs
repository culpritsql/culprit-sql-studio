//! Pure interpretation and wording for closed PostgreSQL transaction-metadata answers.
use super::{
    POSTGRES_TRANSACTION_METADATA_SOURCE, PostgresSlruChange, PostgresSlruChangeGap, PostgresSlruKind,
    PostgresTransactionMetadata, TransactionActor, TransactionMetadataWait, invalid,
};
use crate::retention::RetentionObservation;
use culprit_model::{
    MeasurementScope, NativeActivityIdentity, ObservationBounds, Result, SourceState, identity::BlockingRequestState,
    locate_error, resources::CleanupHorizon, t,
};
use culprit_protocol::{NativeReadContext, NativeRecordIdentity};

/// Borrowed fields from a validated transaction-metadata answer.
pub struct TransactionMetadataInput<'a> {
    pub mechanism: TransactionMetadataWait,
    pub source_state: SourceState,
    pub observation_key: Option<&'a NativeRecordIdentity>,
    pub basis_key: &'a NativeRecordIdentity,
    pub result_context: &'a NativeReadContext,
    pub request_end: Option<BlockingRequestState>,
    pub overflowed_backends: &'a [NativeActivityIdentity],
}

/// Pure report content produced from an authenticated answer, optional native point and SLRU deltas.
#[derive(Clone, Debug, PartialEq)]
pub struct TransactionMetadataPresentation {
    pub mechanism: TransactionMetadataWait,
    pub source_state: SourceState,
    pub summary: String,
    pub investigation: String,
    pub verify: String,
    pub observed_overflows: Vec<NativeActivityIdentity>,
    pub slru_changes: Vec<PostgresSlruChange>,
    pub observed_xmin_sources: Vec<RetentionObservation>,
    pub limitations: Vec<String>,
    pub limitation_messages: Vec<culprit_model::i18n::Message>,
}

impl TransactionMetadataPresentation {
    fn push_limit(&mut self, message: culprit_model::i18n::Message) {
        self.limitations.push(message.render());
        self.limitation_messages.push(message);
    }
}

pub fn explain_with_slrus<Actor: TransactionActor>(
    input: &TransactionMetadataInput<'_>,
    point: Option<&PostgresTransactionMetadata<Actor>>,
    slru_changes: impl FnOnce(bool) -> Result<Vec<PostgresSlruChange>>,
) -> Result<TransactionMetadataPresentation> {
    let (summary, investigation) = match input.mechanism {
        TransactionMetadataWait::Subtransaction => (
            t!("view.transaction_metadata.subtransaction.mechanism"),
            t!("view.transaction_metadata.subtransaction.action"),
        ),
        TransactionMetadataWait::MultiXact => {
            (t!("view.transaction_metadata.multixact.mechanism"), t!("view.transaction_metadata.multixact.action"))
        }
    };
    let mut report = TransactionMetadataPresentation {
        mechanism: input.mechanism,
        source_state: input.source_state,
        summary,
        investigation,
        verify: t!("view.transaction_metadata.verify"),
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
    if input.source_state == SourceState::Partial {
        report.push_limit(culprit_model::message!("view.transaction_metadata.limit.partial"));
    }
    let Some(point) = point else {
        report.slru_changes = slru_changes(false)?;
        append_slru_words(&mut report);
        report.push_limit(culprit_model::message!("view.transaction_metadata.limit.unavailable"));
        return Ok(report);
    };
    let Some(reference_key) = input.observation_key else {
        return Err(locate_error!(invalid()));
    };
    let NativeRecordIdentity::Activity(key) = input.basis_key else {
        return Err(locate_error!(invalid()));
    };
    let expected =
        NativeRecordIdentity::Operational { source: POSTGRES_TRANSACTION_METADATA_SOURCE.into(), key: point.key()? };
    let Some(bounds) =
        ObservationBounds::new(&input.result_context.observed_from, &input.result_context.observed_until)
    else {
        return Err(locate_error!(invalid()));
    };
    if !point.is_valid()
        || *reference_key != expected
        || point.focus != *key
        || input.request_end != Some(point.request_end)
        || input.result_context.target.database().is_none_or(|database| database.database != point.database)
        || !bounds.contains(&point.observed_at)
        || point.retention.holders.iter().any(|holder| !bounds.contains(&holder.observed_at))
        || point.slrus.iter().any(|row| !bounds.contains(&row.observed_at))
    {
        return Err(locate_error!(invalid()));
    }
    let overflows = point
        .caches
        .iter()
        .filter(|cache| cache.overflowed == Some(true))
        .filter_map(|cache| cache.actor.transaction_witness().map(|witness| witness.key.session.clone()))
        .collect::<Vec<_>>();
    if overflows != input.overflowed_backends {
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
                scope = if holder.scope == MeasurementScope::Server { "server" } else { "database" },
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
        report.investigation.push_str("\n\n");
        report.investigation.push_str(&t!("view.transaction_metadata.xmin_session.action"));
        report.verify.push_str("\n\n");
        report.verify.push_str(&t!("view.transaction_metadata.xmin_session.verify"));
    }
    report.slru_changes = slru_changes(true)?;
    append_slru_words(&mut report);
    Ok(report)
}

fn append_slru_words(report: &mut TransactionMetadataPresentation) {
    if !report.slru_changes.iter().any(|change| matches!(change, PostgresSlruChange::Observed { .. })) {
        report.push_limit(culprit_model::message!("view.transaction_metadata.limit.counters"));
    }
    let mut slru_lines = Vec::new();
    for change in &report.slru_changes {
        match change {
            PostgresSlruChange::Unavailable { kind, reason } => slru_lines.push(culprit_model::message!(
                "view.transaction_metadata.slru.unavailable",
                family = family(*kind),
                reason = gap(*reason)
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
