//! What many sessions wait for at the same moment. Each of these waits can be so short that nobody would look at it
//! alone.
use crate::ledger::SeenCrowd;
use culprit_check_kit::incident_limit::WaitLimit;
use culprit_model::{
    NativeActivityIdentity,
    wait_resources::{ObservedWaitResource, SharedThing},
};
use culprit_protocol::activity::ActivityPoint;
use std::collections::{BTreeMap, BTreeSet};

/// Everybody whom one poll saw wait for this.
pub struct Crowd<'a, Row> {
    pub thing: SharedThing,
    pub waiting: Vec<&'a Row>,
}

/// Only what as many wait for as a crowd has. `thing` names it in the words of its engine.
pub fn crowds<'a, S, L>(
    rows: impl IntoIterator<Item = &'a ActivityPoint<S, L>>,
    thing: impl Fn(&ObservedWaitResource) -> Option<SharedThing>,
) -> Vec<Crowd<'a, ActivityPoint<S, L>>> {
    let mut all = BTreeMap::<_, Crowd<'a, ActivityPoint<S, L>>>::new();
    for row in rows {
        let resources = row.request_wait().into_iter().flat_map(|wait| &wait.identified_resources);
        for thing in resources.filter_map(&thing) {
            let crowd = all.entry(thing.subject.clone()).or_insert_with(|| Crowd { thing, waiting: Vec::new() });
            crowd.waiting.push(row);
        }
    }
    all.into_values().filter(|crowd| WaitLimit::WAIT.is_crowd(crowd.sessions())).collect()
}

impl<S, L> Crowd<'_, ActivityPoint<S, L>> {
    /// One session can run several requests at once.
    fn sessions(&self) -> u32 {
        count(self.waiting.iter().map(|row| &row.key.session))
    }

    /// The numbers that later polls are compared with.
    pub fn seen(&self) -> SeenCrowd {
        let mut applications = BTreeMap::<&str, BTreeSet<&NativeActivityIdentity>>::new();
        for row in &self.waiting {
            if let Some(name) = row.client.as_ref().and_then(|client| client.application.as_deref()) {
                applications.entry(name).or_default().insert(&row.key.session);
            }
        }
        let named = applications.into_iter().filter(|(name, _)| !name.is_empty());
        SeenCrowd {
            thing: self.thing.clone(),
            sessions: self.sessions(),
            applications: named.map(|(name, sessions)| (name.to_owned(), count(sessions))).collect(),
        }
    }
}

fn count<'a>(sessions: impl IntoIterator<Item = &'a NativeActivityIdentity>) -> u32 {
    u32::try_from(sessions.into_iter().collect::<BTreeSet<_>>().len()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests;
