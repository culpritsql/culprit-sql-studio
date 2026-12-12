//! A cleanup population preserves measured ages, horizon order and ties. Native identities,
//! session generations and free-form source text are private, including on an embedded read.
use super::super::SourceLabels;
use super::super::pressure::{PressureLabels, holder_kind, transaction_state};
use crate::Profile;
use crate::telemetry::{CollectionStop, RetentionHorizon, RetentionObservation, RetentionSnapshot};
use culprit_model::SensitiveKind as Kind;
use culprit_postgres_knowledge::retention::read::Kind as Reader;
use std::collections::BTreeMap;

type Qualifiers = BTreeMap<String, String>;

pub(in crate::redact) fn known_source(name: &str) -> bool {
    Reader::ALL.into_iter().any(|reader| reader.source() == name)
        || crate::analysis::cleanup::is_cleanup_source(name)
        || matches!(
            name,
            crate::telemetry::POSTGRES_TRANSACTION_METADATA_SOURCE | crate::telemetry::POSTGRES_CLEANUP_SOURCE
        )
}

fn known_horizon(horizon: &RetentionHorizon) -> bool {
    matches!(horizon.native_name.as_str(), "xmin" | "backend_xmin" | "backend_xid" | "transaction" | "catalog_xmin")
}

fn public_horizon_value(horizon: &RetentionHorizon) -> bool {
    known_horizon(horizon)
        && horizon.native_value.parse::<u32>().is_ok_and(|value| value.to_string() == horizon.native_value)
}

pub(in crate::redact) fn visit(read: &RetentionSnapshot, visit: &mut dyn FnMut(Kind, &str)) {
    for source in &read.sources {
        if !known_source(&source.source) {
            visit(Kind::SourceName, &source.source);
        }
    }
    for holder in &read.holders {
        visit(holder_kind(holder.holder), &holder.name);
        visit(Kind::NativeIdentity, &holder.identity.id);
        visit_qualifiers(&holder.identity.qualifiers, visit);
        if let Some(database) = &holder.database {
            visit(Kind::DatabaseName, database);
        }
        if let Some(session) = &holder.session {
            visit(Kind::SessionId, &session.id);
            visit(Kind::SessionGeneration, &session.generation);
        }
        if let Some(pid) = &holder.unresolved_session_id {
            visit(Kind::SessionId, pid);
        }
        if let Some(transaction) = holder.transaction.as_ref().and_then(|tx| tx.native_id.as_deref()) {
            visit(Kind::NativeIdentity, transaction);
        }
        if let Some(query) = holder.query.as_ref().and_then(|query| query.identity.as_ref()) {
            visit(Kind::QueryId, &query.query_id);
            visit_qualifiers(&query.qualifiers, visit);
        }
        for horizon in &holder.horizons {
            if !known_horizon(horizon) {
                visit(Kind::MetricName, &horizon.native_name);
            }
            if !public_horizon_value(horizon) {
                visit(Kind::NativeIdentity, &horizon.native_value);
            }
        }
    }
}

fn visit_qualifiers(qualifiers: &Qualifiers, visit: &mut dyn FnMut(Kind, &str)) {
    for (name, value) in qualifiers {
        visit(Kind::NativeQualifierKey, name);
        visit(Kind::NativeQualifierValue, value);
    }
}

fn redact_qualifiers(qualifiers: &mut Qualifiers, labels: &mut PressureLabels<'_, '_>) -> crate::Result<()> {
    for (key, value) in std::mem::take(qualifiers) {
        let key = labels.distinct(Kind::NativeQualifierKey, &key);
        if qualifiers.insert(key, value).is_some() {
            return Err(CollectionStop::InvalidPage.error());
        }
    }
    // A name previously used on a different holder can sort before newly visited names.
    // Allocate values in the final key order so replay follows precisely the same walk.
    for value in qualifiers.values_mut() {
        *value = labels.distinct(Kind::NativeQualifierValue, value);
    }
    Ok(())
}

fn redact_holder(
    holder: &mut RetentionObservation,
    profile: &Profile,
    labels: &mut PressureLabels<'_, '_>,
) -> crate::Result<()> {
    holder.redact_context();
    holder.name = labels.distinct(holder_kind(holder.holder), &holder.name);
    holder.identity.id = labels.distinct(Kind::NativeIdentity, &holder.identity.id);
    redact_qualifiers(&mut holder.identity.qualifiers, labels)?;
    labels.database(&mut holder.database);
    transaction_state(&mut holder.native_state, profile);
    if let Some(session) = &mut holder.session {
        session.id = labels.distinct(Kind::SessionId, &session.id);
        session.generation = labels.distinct(Kind::SessionGeneration, &session.generation);
    }
    if let Some(pid) = &mut holder.unresolved_session_id {
        *pid = labels.distinct(Kind::SessionId, pid);
    }
    if let Some(id) = holder.transaction.as_mut().and_then(|tx| tx.native_id.as_mut()) {
        *id = labels.distinct(Kind::NativeIdentity, id);
    }
    if let Some(identity) = holder.query.as_mut().and_then(|query| query.identity.as_mut()) {
        identity.query_id = labels.distinct(Kind::QueryId, &identity.query_id);
        redact_qualifiers(&mut identity.qualifiers, labels)?;
    }
    for horizon in &mut holder.horizons {
        if !public_horizon_value(horizon) {
            horizon.native_value = labels.distinct(Kind::NativeIdentity, &horizon.native_value);
        }
        if !known_horizon(horizon) {
            horizon.native_name = labels.distinct(Kind::MetricName, &horizon.native_name);
        }
    }
    Ok(())
}

pub(in crate::redact) fn redact(
    mut read: RetentionSnapshot,
    selected: &str,
    profile: &Profile,
    sources: &mut SourceLabels<'_, '_>,
    labels: &mut PressureLabels<'_, '_>,
) -> crate::Result<RetentionSnapshot> {
    if !read.is_valid() || !read.holders.iter().all(|holder| holder.fits_database_capture(selected)) {
        return Err(CollectionStop::InvalidPage.error());
    }
    for holder in &mut read.holders {
        redact_holder(holder, profile, labels)?;
    }
    for source in read
        .sources
        .iter_mut()
        .map(|s| &mut s.source)
        .chain(&mut read.coverage.native_sources)
        .chain(read.holders.iter_mut().map(|h| &mut h.source))
    {
        *source = sources.name(source);
    }
    if !read.is_valid() {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok(read)
}

#[cfg(test)]
mod tests;
