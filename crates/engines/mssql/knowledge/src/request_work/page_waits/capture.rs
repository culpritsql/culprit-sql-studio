//! Only the originally admitted activity population can select paired task reads.
use super::NativePageWaitSnapshot;
use culprit_model::{ActivityKey, NativeIdentity, SharedResourceIdentity};
use culprit_protocol::NativeReadContext;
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
}

pub struct PagePopulationRead {
    pub context: NativeReadContext,
    pub snapshot: NativePageWaitSnapshot,
    pub limited: bool,
    pub task_visibility_unavailable: bool,
}
