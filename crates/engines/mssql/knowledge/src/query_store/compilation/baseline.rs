//! A compact prior read retains exact compilation counters, never SQL, plans or memory allocations.
use super::MssqlQueryCompilation;
use crate::dataset::is_about_the_database;
use culprit_model::{
    Comparison, Counter, DatabaseIdentity, NativeQueryIdentity, ResetMarker, Result, ScanReference, SourceState,
    ids::valid_evidence_key as valid_key,
    serialization::{JsonSizeError, json_size},
    time::{canonical_time, valid_reset},
};
use culprit_protocol::{CollectionStop, NativeReadContext, QueryIdGeneration, database_resource_id};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

pub const MAX_QUERY_COMPILATION_OBSERVATIONS: usize = 10_000;
pub const MAX_COMPILATION_BASELINE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CompilationBaseline {
    pub reference: Option<ScanReference>,
    pub source: String,
    pub context: Option<NativeReadContext>,
    pub source_state: Option<SourceState>,
    pub query_ids: QueryIdGeneration,
    pub points: Vec<CompilationCounterPoint>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CompilationCounterPoint {
    pub observation_key: String,
    pub identity: NativeQueryIdentity,
    pub compilations: Counter,
    /// Native lifetime mean elapsed microseconds; never CPU, execution time or compilation memory.
    pub average_duration_us: f64,
    pub last_compile_at: String,
    pub reset: ResetMarker,
}

/// Whether a read that ended like this got an answer whose counters can be compared, be it with a gap.
pub(super) fn readable(state: Option<SourceState>) -> bool {
    matches!(state, Some(SourceState::Collected | SourceState::Empty | SourceState::Partial))
}

impl CompilationCounterPoint {
    pub fn from_compilation(key: &str, native: &MssqlQueryCompilation) -> Self {
        Self {
            observation_key: key.to_owned(),
            identity: native.identity.clone(),
            compilations: native.compilations,
            average_duration_us: native.average_duration_us,
            last_compile_at: native.last_compile_at.clone(),
            reset: native.reset.clone(),
        }
    }

    pub fn is_valid(&self) -> bool {
        MssqlQueryCompilation::identity_key(&self.identity).is_ok_and(|key| key == self.observation_key)
            && self.average_duration_us.is_finite()
            && self.average_duration_us >= 0.0
            && canonical_time(&self.last_compile_at).is_ok()
            && valid_reset(&self.reset)
    }
}

impl CompilationBaseline {
    pub fn from_points(
        source: &str,
        context: Option<NativeReadContext>,
        source_state: Option<SourceState>,
        query_ids: QueryIdGeneration,
        points: impl IntoIterator<Item = Result<CompilationCounterPoint>>,
        reference: Option<ScanReference>,
    ) -> Result<Self> {
        let mut baseline =
            Self { reference, source: source.into(), context, source_state, query_ids, points: Vec::new() };
        let mut retained = bounded_size(&baseline, MAX_COMPILATION_BASELINE_BYTES)?;
        for point in points {
            if baseline.points.len() == MAX_QUERY_COMPILATION_OBSERVATIONS {
                return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
            }
            let point = point?;
            let comma = usize::from(!baseline.points.is_empty());
            let remaining = MAX_COMPILATION_BASELINE_BYTES.saturating_sub(retained).saturating_sub(comma);
            let bytes = bounded_size(&point, remaining)?;
            retained = retained
                .checked_add(comma)
                .and_then(|bytes_so_far| bytes_so_far.checked_add(bytes))
                .filter(|bytes| *bytes <= MAX_COMPILATION_BASELINE_BYTES)
                .ok_or_else(|| CollectionStop::ByteLimit.error())?;
            baseline.points.push(point);
        }
        if !baseline.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(baseline)
    }

    pub fn is_valid(&self) -> bool {
        let mut keys = BTreeSet::new();
        valid_key(&self.source)
            && self.query_ids.is_valid()
            && self.context.as_ref().is_none_or(compilation_context_is_valid)
            && self.reference.as_ref().is_none_or(|reference| canonical_time(&reference.taken_at).is_ok())
            && self
                .reference
                .as_ref()
                .and_then(|reference| reference.database.as_ref())
                .zip(self.context.as_ref())
                .is_none_or(|(database, context)| native_context_fits_database(context, database))
            && self.points.len() <= MAX_QUERY_COMPILATION_OBSERVATIONS
            && self.points.iter().all(|point| point.is_valid() && keys.insert(&point.observation_key))
            && match self.source_state {
                Some(SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable) => {
                    self.points.is_empty()
                }
                _ => true,
            }
            && json_size(self, MAX_COMPILATION_BASELINE_BYTES).is_ok()
    }
}

fn bounded_size(value: &impl Serialize, limit: usize) -> Result<usize> {
    json_size(value, limit).map_err(|error| match error {
        JsonSizeError::LimitExceeded => CollectionStop::ByteLimit.error(),
        JsonSizeError::Serialization => culprit_model::locate_error!(CollectionStop::InvalidPage.error()),
    })
}

pub fn compilation_context_is_valid(context: &NativeReadContext) -> bool {
    context.is_valid()
        && context.target.database().is_some()
        && is_about_the_database(&context.target, &context.partition)
}

pub fn native_context_fits_database(context: &NativeReadContext, database: &DatabaseIdentity) -> bool {
    context.target.database().is_some_and(|observed| {
        if observed.incarnation.is_some() && database.incarnation.is_some() {
            database_resource_id(observed)
                .ok()
                .zip(database_resource_id(database).ok())
                .is_some_and(|(left, right)| left == right)
        } else {
            observed.comparison(database) == Comparison::Compatible
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn point(query_id: &str) -> CompilationCounterPoint {
        let identity = NativeQueryIdentity {
            query_id: query_id.into(),
            qualifiers: [
                ("context_settings_id".into(), "5".into()),
                ("object_id".into(), "0".into()),
                ("query_hash".into(), "0123456789ABCDEF".into()),
                ("initial_compile_at".into(), "2026-10-01T10:00:00Z".into()),
            ]
            .into(),
        };
        CompilationCounterPoint {
            observation_key: MssqlQueryCompilation::identity_key(&identity).unwrap(),
            identity,
            compilations: Counter::new(7),
            average_duration_us: 1200.0,
            last_compile_at: "2026-10-01T12:00:00Z".into(),
            reset: ResetMarker::Unknown,
        }
    }

    #[test]
    fn an_earlier_read_is_kept_with_each_of_its_statements_once() {
        let kept = |points: Vec<Result<CompilationCounterPoint>>| {
            let (state, query_ids) = (Some(SourceState::Partial), QueryIdGeneration::InTarget);
            CompilationBaseline::from_points("query compilation", None, state, query_ids, points, None)
        };
        let baseline = kept(vec![Ok(point("42")), Ok(point("43"))]).unwrap();
        assert_eq!(baseline.points, [point("42"), point("43")]);
        assert!(kept(vec![Ok(point("42")), Ok(point("42"))]).is_err());
        assert!(kept(vec![Ok(point("42")), Err(CollectionStop::InvalidPage.error())]).is_err());
        let mut relabelled = point("42");
        relabelled.observation_key = point("43").observation_key;
        assert!(kept(vec![Ok(relabelled)]).is_err());
    }
}
