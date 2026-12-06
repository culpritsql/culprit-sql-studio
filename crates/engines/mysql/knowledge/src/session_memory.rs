//! Tracked session allocations are neither execution grants nor process resident memory. A current event is
//! independently observed session context; it does not identify the statement that made an allocation.
use culprit_check_kit::sections::memory_source_limitation;
use culprit_model::coverage::consistent_source;
use culprit_model::identity::{native_properties_valid, valid_activity_label};
use culprit_model::ids::valid_evidence_key;
use culprit_model::time::{ObservationBounds, canonical_time};
use culprit_model::{
    Counter, Error, NativeActivityIdentity, NativeIdentity, Result, SharedResourceIdentity, SharedResourceKind,
    SourceOutcome, format, key, locate_error, t,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ts_rs::TS;

pub const MAX_SESSION_MEMORY_OBSERVATIONS: usize = 4096;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct SessionMemoryContext {
    pub request: NativeActivityIdentity,
    pub observed_at: String,
    pub database: Option<String>,
    pub query_hash: Option<String>,
}

impl SessionMemoryContext {
    pub fn is_valid(&self) -> bool {
        self.request.is_valid()
            && self.observed_at.len() <= 64
            && canonical_time(&self.observed_at).is_ok()
            && self.database.as_deref().is_none_or(valid_activity_label)
            && self.query_hash.as_deref().is_none_or(valid_activity_label)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct SessionMemoryObservation {
    pub source: String,
    pub identity: NativeIdentity,
    pub observed_at: String,
    pub session: NativeActivityIdentity,
    /// Only the native tracking state at this read; it cannot qualify the session's earlier lifetime.
    pub tracking_enabled: bool,
    pub current_bytes: Option<String>,
    pub controlled_current_bytes: Option<String>,
    pub high_water_bytes: Option<String>,
    pub controlled_high_water_bytes: Option<String>,
    pub current_context: Option<SessionMemoryContext>,
    /// Native instrumentation/configuration values retain their names without common interpretation.
    pub native_properties: BTreeMap<String, String>,
}

impl SessionMemoryObservation {
    pub fn key(&self) -> Result<String> {
        self.identity.key()
    }

    pub fn is_valid(&self) -> bool {
        let values = [
            &self.current_bytes,
            &self.controlled_current_bytes,
            &self.high_water_bytes,
            &self.controlled_high_water_bytes,
        ];
        valid_evidence_key(&self.source)
            && self.identity.is_valid()
            && self.session.is_valid()
            && self.observed_at.len() <= 64
            && canonical_time(&self.observed_at).is_ok()
            && values.into_iter().flatten().all(|value| Counter::from_native_decimal(value).is_some())
            && (self.tracking_enabled || values.into_iter().all(Option::is_none))
            && self.current_context.as_ref().is_none_or(SessionMemoryContext::is_valid)
            && native_properties_valid(&self.native_properties)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct SessionMemorySnapshot {
    pub source: String,
    pub observed_from: String,
    pub observed_until: String,
    pub resource: SharedResourceIdentity,
    pub observations: Vec<SessionMemoryObservation>,
}

impl SessionMemorySnapshot {
    pub fn is_valid(&self) -> bool {
        let Some(bounds) = ObservationBounds::new(&self.observed_from, &self.observed_until) else {
            return false;
        };
        let mut keys = BTreeSet::new();
        valid_evidence_key(&self.source)
            && self.resource.is_valid()
            && self.resource.engine == crate::ID
            && self.resource.kind == SharedResourceKind::Instance
            && self.observed_from.len() <= 64
            && self.observed_until.len() <= 64
            && self.observations.len() <= MAX_SESSION_MEMORY_OBSERVATIONS
            && self.observations.iter().all(|row| {
                row.is_valid()
                    && row.source == self.source
                    && bounds.contains(&row.observed_at)
                    && row.current_context.as_ref().is_none_or(|context| bounds.contains(&context.observed_at))
                    && row.key().is_ok_and(|key| keys.insert(key))
            })
    }
}

/// Presentation of MySQL's observed allocation population, independent of execution grants.
pub struct SessionMemoryPresentation {
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<SessionMemoryParticipant>,
}

pub struct SessionMemoryParticipant {
    pub observation_key: String,
    pub observation_identity: NativeIdentity,
    pub title: String,
    pub explanation: String,
    pub investigation: String,
    pub verify: String,
}

pub fn explain(
    observations: &[&SessionMemoryObservation],
    source: Option<&SourceOutcome>,
) -> Result<SessionMemoryPresentation> {
    let mut cases = validate(observations, source)?;
    cases.sort_by(|left, right| left.key.cmp(&right.key));
    let mut limitations = vec![
        t!("view.session_memory.limit.observation"),
        t!("view.session_memory.limit.tracked_subset"),
        t!("view.session_memory.limit.high_water"),
        t!("view.session_memory.limit.context"),
        t!("view.session_memory.limitation.monitoring"),
    ];
    if observations.iter().any(|row| !row.tracking_enabled) {
        limitations.push(t!("view.session_memory.limit.disabled"));
    }
    limitations.extend(memory_source_limitation(source));
    Ok(SessionMemoryPresentation {
        title: t!("view.session_memory.title"),
        summary: if observations.is_empty() {
            t!("view.session_memory.summary.empty")
        } else {
            t!(
                "view.session_memory.summary.participants",
                n = observations.len(),
                count = format::count(observations.len() as f64)
            )
        },
        limitations,
        entries: cases.into_iter().map(render).collect(),
    })
}

struct Participant<'a> {
    observation: &'a SessionMemoryObservation,
    key: String,
}

fn validate<'a>(
    observations: &[&'a SessionMemoryObservation],
    source: Option<&SourceOutcome>,
) -> Result<Vec<Participant<'a>>> {
    if observations.len() > MAX_SESSION_MEMORY_OBSERVATIONS
        || !consistent_source(source, observations.iter().map(|row| row.source.as_str()))
    {
        return Err(locate_error!(invalid()));
    }
    let mut keys = BTreeSet::new();
    observations
        .iter()
        .map(|observation| {
            if !observation.is_valid() {
                return Err(locate_error!(invalid()));
            }
            let key = observation.key()?;
            if !keys.insert(key.clone()) {
                return Err(locate_error!(invalid()));
            }
            Ok(Participant { observation, key })
        })
        .collect()
}

fn render(participant: Participant<'_>) -> SessionMemoryParticipant {
    let row = participant.observation;
    let (title, explanation) = if !row.tracking_enabled {
        (t!("view.session_memory.disabled.title"), t!("view.session_memory.disabled.explanation"))
    } else if let Some(bytes) = &row.current_bytes {
        (
            t!("view.session_memory.tracked.title", bytes = format::digits(bytes.clone())),
            t!("view.session_memory.tracked.explanation"),
        )
    } else {
        (t!("view.session_memory.unknown.title"), t!("view.session_memory.unknown.explanation"))
    };
    let mut details = vec![explanation];
    details.push(if row.current_context.is_some() {
        t!("view.session_memory.context.observed")
    } else {
        t!("view.session_memory.context.unavailable")
    });
    for (value, message) in [
        (&row.current_bytes, key!("view.session_memory.metric.current")),
        (&row.controlled_current_bytes, key!("view.session_memory.metric.controlled_current")),
        (&row.high_water_bytes, key!("view.session_memory.metric.high_water")),
        (&row.controlled_high_water_bytes, key!("view.session_memory.metric.controlled_high_water")),
    ] {
        if let Some(value) = value {
            details.push(culprit_model::i18n::t(message, &[("n", format::digits(value.clone()).into())]));
        }
    }
    SessionMemoryParticipant {
        observation_key: participant.key,
        observation_identity: row.identity.clone(),
        title,
        explanation: details.join(" "),
        investigation: t!("view.session_memory.investigation"),
        verify: t!("view.session_memory.verify"),
    }
}

fn invalid() -> Error {
    Error::invalid(t!("view.session_memory.invalid_capture"))
}
