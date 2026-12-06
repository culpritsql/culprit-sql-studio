//! Validate and index one population without selecting a native evidence owner.

use culprit_model::{ActivityKey, NativeActivityIdentity, Result};
use std::collections::{BTreeMap, BTreeSet};

use crate::CollectionStop;

use super::ActivityWaitOwner;

pub trait ActivityFrameParticipant {
    fn activity_key(&self) -> &ActivityKey;
    fn current_statement_identity(&self) -> Option<&culprit_model::NativeIdentity> {
        None
    }
    fn blocking_owners(&self) -> &[ActivityWaitOwner] {
        &[]
    }
    fn is_valid(&self) -> bool;
    fn has_session_generation_authority(&self) -> bool;
}

pub struct ActivityIndex<'a, Row> {
    by_key: BTreeMap<ActivityKey, &'a Row>,
    by_session: BTreeMap<NativeActivityIdentity, Vec<&'a Row>>,
    disqualified_sessions: BTreeSet<NativeActivityIdentity>,
}

impl<'a, Row: ActivityFrameParticipant> ActivityIndex<'a, Row> {
    pub fn new(rows: impl IntoIterator<Item = &'a Row>) -> Result<Self> {
        Self::with_authority(rows, |row| row.has_session_generation_authority())
    }

    pub fn with_authority(
        rows: impl IntoIterator<Item = &'a Row>,
        mut has_authority: impl FnMut(&'a Row) -> bool,
    ) -> Result<Self> {
        let mut by_key = BTreeMap::new();
        let mut by_session: BTreeMap<NativeActivityIdentity, Vec<&Row>> = BTreeMap::new();
        let mut generations = BTreeMap::new();
        let mut disqualified_sessions = BTreeSet::new();
        for row in rows {
            let key = row.activity_key();
            if !row.is_valid() || by_key.insert(key.clone(), row).is_some() {
                return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
            }
            if generations
                .insert(key.session.id.clone(), key.session.generation.clone())
                .is_some_and(|before| before != key.session.generation)
            {
                return Err(CollectionStop::SourceChanged.error());
            }
            by_session.entry(key.session.clone()).or_default().push(row);
            if !has_authority(row) {
                disqualified_sessions.insert(key.session.clone());
            }
        }
        Ok(Self { by_key, by_session, disqualified_sessions })
    }

    pub fn by_key(&self) -> &BTreeMap<ActivityKey, &'a Row> {
        &self.by_key
    }

    pub fn by_session(&self) -> &BTreeMap<NativeActivityIdentity, Vec<&'a Row>> {
        &self.by_session
    }

    pub fn into_disqualified_sessions(self) -> BTreeSet<NativeActivityIdentity> {
        self.disqualified_sessions
    }

    pub fn has_session_generation_authority(&self, identity: &NativeActivityIdentity) -> bool {
        self.by_session.contains_key(identity) && !self.session_generation_is_disqualified(identity)
    }

    pub fn session_generation_is_disqualified(&self, identity: &NativeActivityIdentity) -> bool {
        self.disqualified_sessions.contains(identity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Row {
        key: ActivityKey,
        established: bool,
    }

    impl ActivityFrameParticipant for Row {
        fn activity_key(&self) -> &ActivityKey {
            &self.key
        }

        fn is_valid(&self) -> bool {
            self.key.is_valid()
        }

        fn has_session_generation_authority(&self) -> bool {
            self.established
        }
    }

    #[test]
    fn activity_population_distinguishes_duplicate_frames_from_changed_sessions() {
        let mut original = Row {
            key: ActivityKey {
                session: NativeActivityIdentity { id: "17".into(), generation: "first".into() },
                request: None,
                transaction: None,
            },
            established: false,
        };
        let observed = ActivityIndex::new([&original]).unwrap();
        assert!(!observed.has_session_generation_authority(&original.key.session));
        let duplicate = ActivityIndex::new([&original, &original]).err().unwrap();
        assert_eq!(CollectionStop::from_error(&duplicate), CollectionStop::InvalidPage);
        let mut replacement = Row { key: original.key.clone(), established: true };
        replacement.key.session.generation = "second".into();
        let changed = ActivityIndex::new([&original, &replacement]).err().unwrap();
        assert_eq!(CollectionStop::from_error(&changed), CollectionStop::SourceChanged);
        original.established = true;
        assert!(ActivityIndex::new([&original]).unwrap().has_session_generation_authority(&original.key.session));
    }
}
