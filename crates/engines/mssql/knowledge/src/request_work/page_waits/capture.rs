//! Only the originally admitted activity population can select paired task reads.
use super::{NativePageWaitSnapshot, PageWaitRelation, PageWaitRequestState};
use culprit_model::{ActivityKey, NativeIdentity, SharedResourceIdentity};
use culprit_protocol::{NativeReadContext, SourcePartition, request_work::NativeRequestOrigin};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Native actors from one original Activity capture, without SQL, client details or copied counter bodies.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ActivityRequestSelector {
    pub key: ActivityKey,
    pub statement_identity: NativeIdentity,
}
impl ActivityRequestSelector {
    pub fn is_valid(&self) -> bool {
        self.key.is_valid() && self.key.request.is_some() && self.statement_identity.is_valid()
    }

    /// A canonical full roster has one statement token per exact native request generation.
    pub fn is_canonical(requests: &[Self]) -> bool {
        !requests.is_empty()
            && requests.len() <= culprit_protocol::activity::MAX_ACTIVITY_FRAME_OBSERVATIONS
            && requests.iter().all(Self::is_valid)
            && requests.windows(2).all(|pair| pair[0].key < pair[1].key)
    }
}

pub enum PagePopulation {
    Database,
    SharedTempdb(SharedResourceIdentity),
    Paired { original: Box<NativeReadContext>, requests: Vec<ActivityRequestSelector> },
    Focused { lookup: Box<PageWaitLookup>, shared: Option<(SharedResourceIdentity, SourcePartition)> },
}

pub struct PagePopulationRead {
    pub context: NativeReadContext,
    pub snapshot: NativePageWaitSnapshot,
    pub limited: bool,
    pub task_visibility_unavailable: bool,
    pub focus: Option<PageWaitFocusCheck>,
}

impl PagePopulationRead {
    /// Row caps take precedence over missing task visibility when recording why a page-wait read stopped.
    pub fn stopped(&self) -> Option<culprit_protocol::CollectionStop> {
        if self.limited {
            Some(culprit_protocol::CollectionStop::RowLimit)
        } else {
            self.task_visibility_unavailable.then_some(culprit_protocol::CollectionStop::SourceUnavailable)
        }
    }
}

/// The host authenticates the parent receipt. The reader needs only these original native coordinates.
pub struct PageWaitLookup {
    pub origin: NativeRequestOrigin,
    pub epoch: String,
    pub query_hash: Option<String>,
    pub wait_type: String,
    pub resource: culprit_model::wait_resources::ObservedWaitResource,
}

pub struct PageWaitFocusCheck {
    pub observed_from: String,
    pub observed_until: String,
    pub request: PageWaitRequestState,
    pub wait: PageWaitRelation,
}
impl PageWaitFocusCheck {
    pub fn is_valid_after(&self, original_at: &str) -> bool {
        use culprit_model::time::ObservationBounds;
        ObservationBounds::new(original_at, &self.observed_from).is_some()
            && ObservationBounds::new(&self.observed_from, &self.observed_until).is_some()
            && self.request.admits_wait_relation(self.wait)
    }
    pub fn permits_page_lookup(&self, original_at: &str) -> bool {
        self.is_valid_after(original_at) && self.request.permits_page_lookup(self.wait)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::DatabaseIdentity;
    use culprit_protocol::CollectionStop;

    fn population_read(limited: bool, task_visibility_unavailable: bool) -> PagePopulationRead {
        PagePopulationRead {
            context: NativeReadContext {
                target: DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None).into(),
                partition: SourcePartition::Target,
                database_writable: Some(true),
                observed_from: "2026-01-01T00:00:00Z".into(),
                observed_until: "2026-01-01T00:00:01Z".into(),
            },
            snapshot: NativePageWaitSnapshot {
                source: "page_wait_targets".into(),
                observed_from: "2026-01-01T00:00:00Z".into(),
                observed_until: "2026-01-01T00:00:01Z".into(),
                observations: Vec::new(),
            },
            limited,
            task_visibility_unavailable,
            focus: None,
        }
    }

    #[test]
    fn page_population_stop_prefers_row_limit_over_task_visibility_unavailable() {
        assert_eq!(population_read(true, true).stopped(), Some(CollectionStop::RowLimit));
        assert_eq!(population_read(false, true).stopped(), Some(CollectionStop::SourceUnavailable));
        assert_eq!(population_read(false, false).stopped(), None);
    }
}
