//! Validate and index one population without selecting a native evidence owner.

use culprit_model::{ActivityKey, NativeActivityIdentity, Result};
use std::collections::{BTreeMap, BTreeSet};

use crate::CollectionStop;

use super::{ActivityPopulation, ActivityWaitOwner};

/// Structural view of one activity row in a frame, carrying no engine-scoped authority.
/// Cross-engine observation unions implement only this trait and must supply explicit
/// engine-scoped authority via `ActivityIndex::with_authority`.
pub trait ActivityFrameEntry {
    fn activity_key(&self) -> &ActivityKey;
    fn current_statement_identity(&self) -> Option<&culprit_model::NativeIdentity> {
        None
    }
    fn blocking_owners(&self) -> &[ActivityWaitOwner] {
        &[]
    }
    fn entry_is_valid(&self) -> bool;
    /// Whether the session did this at the moment of the read.
    fn is_kind(&self, kind: super::SessionKind) -> bool;
}

/// Single-engine native activity participant whose own type enforces its engine's
/// session-generation authority contract. Cross-engine unions must not implement this trait.
pub trait ActivityFrameParticipant: ActivityFrameEntry {
    fn is_valid(&self) -> bool {
        self.entry_is_valid()
    }
    fn has_session_generation_authority(&self) -> bool;
}

pub struct ActivityIndex<'a, Row> {
    by_key: BTreeMap<ActivityKey, &'a Row>,
    by_session: BTreeMap<NativeActivityIdentity, Vec<&'a Row>>,
    disqualified_sessions: BTreeSet<NativeActivityIdentity>,
}

impl crate::ActivityReferenceCoverage {
    pub fn for_rows<Row: ActivityFrameEntry>(snapshot: &super::ActivitySnapshotDescription, rows: &[Row]) -> Self {
        Self {
            observations: rows.len() as u32,
            complete: snapshot.is_valid()
                && rows.len() == snapshot.observations as usize
                && ActivityIndex::validate_rows(rows, snapshot.population.names_each_session()).is_ok(),
        }
    }
}

impl<'a, Row: ActivityFrameParticipant> ActivityIndex<'a, Row> {
    pub fn new(rows: impl IntoIterator<Item = &'a Row>) -> Result<Self> {
        Self::with_authority(rows, |row| row.has_session_generation_authority())
    }
}

impl<'a, Row: ActivityFrameEntry> ActivityIndex<'a, Row> {
    fn validated_key(
        row: &'a Row,
        ids_are_unique: bool,
        generations: &mut BTreeMap<&'a str, &'a str>,
    ) -> Result<&'a ActivityKey> {
        if !row.entry_is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let key = row.activity_key();
        let before = generations.insert(&key.session.id, &key.session.generation);
        if ids_are_unique && before.is_some_and(|before| before != key.session.generation) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(key)
    }

    /// Validate structural row validity, key uniqueness, and a single generation per session ID
    /// without computing or granting session-generation authority.
    pub fn validate(rows: impl IntoIterator<Item = &'a Row>) -> Result<()> {
        Self::validate_rows(rows, true)
    }

    fn validate_rows(rows: impl IntoIterator<Item = &'a Row>, ids_are_unique: bool) -> Result<()> {
        let mut by_key = BTreeSet::new();
        let mut generations = BTreeMap::new();
        for row in rows {
            let key = Self::validated_key(row, ids_are_unique, &mut generations)?;
            if !by_key.insert(key) {
                return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
            }
        }
        Ok(())
    }

    /// Repeated workers and different generations can occur in an assortment of borrowed
    /// points. Their refusals confer no frame membership or positive authority.
    pub fn observed_generation_refusals(
        rows: impl IntoIterator<Item = &'a Row>,
        mut has_authority: impl FnMut(&'a Row) -> bool,
    ) -> Result<BTreeSet<NativeActivityIdentity>> {
        let mut refused = BTreeSet::new();
        for row in rows {
            if !row.entry_is_valid() {
                return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
            }
            if !has_authority(row) {
                refused.insert(row.activity_key().session.clone());
            }
        }
        Ok(refused)
    }

    pub fn with_authority(
        rows: impl IntoIterator<Item = &'a Row>,
        has_authority: impl FnMut(&'a Row) -> bool,
    ) -> Result<Self> {
        Self::index(rows, true, has_authority)
    }

    /// The rows of one poll, which says what it lists.
    pub fn of_population(
        rows: impl IntoIterator<Item = &'a Row>,
        population: ActivityPopulation,
        has_authority: impl FnMut(&'a Row) -> bool,
    ) -> Result<Self> {
        Self::index(rows, population.names_each_session(), has_authority)
    }

    fn index(
        rows: impl IntoIterator<Item = &'a Row>,
        ids_are_unique: bool,
        mut has_authority: impl FnMut(&'a Row) -> bool,
    ) -> Result<Self> {
        let mut by_key = BTreeMap::new();
        let mut by_session: BTreeMap<NativeActivityIdentity, Vec<&Row>> = BTreeMap::new();
        let mut generations = BTreeMap::new();
        let mut disqualified_sessions = BTreeSet::new();
        for row in rows {
            let key = Self::validated_key(row, ids_are_unique, &mut generations)?;
            if by_key.insert(key.clone(), row).is_some() {
                return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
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

    /// Count a session once even when several of its concurrent requests qualify.
    pub fn sessions_with(&self, matches: impl Fn(&Row) -> bool) -> u32 {
        self.by_session.values().filter(|requests| requests.iter().any(|row| matches(row))).count() as u32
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

    /// A session edge can name one request only when its generation is authoritative
    /// and no concurrent peer could be the participant.
    pub fn sole_session_member(&self, identity: &NativeActivityIdentity) -> Option<&'a Row> {
        let [row] = self.by_session.get(identity)?.as_slice() else { return None };
        (!self.session_generation_is_disqualified(identity)).then_some(*row)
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

    impl ActivityFrameEntry for Row {
        fn activity_key(&self) -> &ActivityKey {
            &self.key
        }

        fn entry_is_valid(&self) -> bool {
            self.key.is_valid()
        }

        fn is_kind(&self, kind: crate::activity::SessionKind) -> bool {
            kind == crate::activity::SessionKind::Runs && self.key.request.is_some()
        }
    }

    impl ActivityFrameParticipant for Row {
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
        assert!(observed.sole_session_member(&original.key.session).is_none());
        let duplicate = ActivityIndex::new([&original, &original]).err().unwrap();
        assert_eq!(CollectionStop::from_error(&duplicate), CollectionStop::InvalidPage);
        let mut replacement = Row { key: original.key.clone(), established: true };
        replacement.key.session.generation = "second".into();
        let changed = ActivityIndex::new([&original, &replacement]).err().unwrap();
        assert_eq!(CollectionStop::from_error(&changed), CollectionStop::SourceChanged);
        original.established = true;
        let confirmed = ActivityIndex::new([&original]).unwrap();
        assert!(confirmed.has_session_generation_authority(&original.key.session));
        assert!(std::ptr::eq(confirmed.sole_session_member(&original.key.session).unwrap(), &original));
        let peer = Row {
            key: ActivityKey {
                request: Some(NativeActivityIdentity { id: "2".into(), generation: "query".into() }),
                ..original.key.clone()
            },
            established: true,
        };
        let concurrent = ActivityIndex::new([&original, &peer]).unwrap();
        assert!(concurrent.has_session_generation_authority(&original.key.session));
        assert!(concurrent.sole_session_member(&original.key.session).is_none());
    }

    #[test]
    fn two_queries_of_one_user_are_two_sessions_in_a_list_of_queries_and_nowhere_else() {
        fn index(rows: &[Row], population: ActivityPopulation) -> Result<ActivityIndex<'_, Row>> {
            ActivityIndex::of_population(rows, population, |_| true)
        }
        let query = |id: &str| Row {
            key: ActivityKey {
                session: NativeActivityIdentity { id: "app".into(), generation: format!("of {id}") },
                request: Some(NativeActivityIdentity { id: id.into(), generation: "75000000".into() }),
                transaction: None,
            },
            established: true,
        };
        let rows = [query("one"), query("two")];
        let listed = index(&rows, ActivityPopulation::InitialQueriesInCurrentDatabase).unwrap();
        for row in &rows {
            assert!(std::ptr::eq(listed.sole_session_member(&row.key.session).unwrap(), row));
        }
        for population in [
            ActivityPopulation::ClientBackends,
            ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
            ActivityPopulation::UserSessionsCurrentRequestsAndBlockers,
            ActivityPopulation::DefaultDatabaseConnections,
            ActivityPopulation::NodeClientBackendsAndConnectionWorkers,
        ] {
            let refused = index(&rows, population).err().unwrap();
            assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceChanged, "{population:?}");
        }
        let mut snapshot = super::super::tests::description(2, true);
        for (population, complete) in
            [(ActivityPopulation::InitialQueriesInCurrentDatabase, true), (ActivityPopulation::ClientBackends, false)]
        {
            snapshot.population = population;
            assert_eq!(crate::ActivityReferenceCoverage::for_rows(&snapshot, &rows).complete, complete);
        }
        let twice = [query("one"), query("one")];
        let refused = index(&twice, ActivityPopulation::InitialQueriesInCurrentDatabase).err().unwrap();
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::InvalidPage);
    }

    #[test]
    fn activity_selection_requires_native_authority_and_a_measured_wait_in_scope() {
        use crate::activity::{ActivityBlockingStatus, ActivityCondition, selection::ActivityTiming};
        use crate::collector_fleet::ActivityPolicy;
        use culprit_model::ActivityScopeBasis;

        let mut row = Row {
            key: ActivityKey {
                session: NativeActivityIdentity { id: "17".into(), generation: "start".into() },
                request: Some(NativeActivityIdentity { id: "1".into(), generation: "query".into() }),
                transaction: None,
            },
            established: false,
        };
        let timing = |wait_elapsed_ms| ActivityTiming {
            scope: ActivityScopeBasis::InstanceMember,
            blocking_status: ActivityBlockingStatus::Unknown,
            idle: false,
            open_transactions: None,
            elapsed_ms: Some(culprit_model::Counter::new(60_000)),
            waiting_on_lock: Some(true),
            wait_elapsed_ms,
            is_maintenance: false,
            known_limit_ms: None,
        };
        let policy = ActivityPolicy { running_after_ms: Some(60_000), blocked_after_ms: 30_000 };
        let refused = ActivityIndex::new([&row])
            .unwrap()
            .select_activity(&policy, true, |_| timing(Some(culprit_model::Counter::new(30_000))))
            .unwrap();
        assert!(refused.conditions.is_empty());
        assert!(refused.uncertain.contains(&row.key));
        row.established = true;
        let index = ActivityIndex::new([&row]).unwrap();
        let outside =
            index.select_activity(&policy, false, |_| timing(Some(culprit_model::Counter::new(30_000)))).unwrap();
        assert!(outside.keys.is_empty());
        for (chosen, known, is_maintenance, elapsed, is_long) in [
            (None, None, false, 299_999, false),
            (None, None, false, 300_000, true),
            (None, None, true, 86_400_000, false),
            (None, Some(60_000), false, 60_000, true),
            (None, Some(600_000), false, 599_999, false),
            (None, Some(60_000), true, 86_400_000, false),
            (Some(60_000), None, false, 59_999, false),
            (Some(60_000), None, false, 60_000, true),
            (Some(60_000), Some(600_000), false, 60_000, true),
            (Some(60_000), None, true, 60_000, true),
            (Some(600_000), Some(60_000), false, 599_999, false),
        ] {
            let policy = ActivityPolicy { running_after_ms: chosen, ..ActivityPolicy::default() };
            let seen = index
                .select_activity(&policy, true, |_| ActivityTiming {
                    elapsed_ms: Some(culprit_model::Counter::new(elapsed)),
                    is_maintenance,
                    known_limit_ms: known,
                    ..timing(None)
                })
                .unwrap();
            let found = seen.conditions.get(&row.key).is_some_and(|all| all.contains(&ActivityCondition::LongRunning));
            assert_eq!(found, is_long, "{chosen:?}, {known:?}, maintenance {is_maintenance}, {elapsed} ms");
        }
        let blocked =
            |_: &_| ActivityTiming { is_maintenance: true, ..timing(Some(culprit_model::Counter::new(30_000))) };
        let blocked = index.select_activity(&ActivityPolicy::default(), true, blocked).unwrap();
        assert_eq!(blocked.conditions[&row.key], [ActivityCondition::Blocked], "maintenance that waits for a lock");
        let unknown_wait = index.select_activity(&policy, true, |_| timing(None)).unwrap();
        assert_eq!(unknown_wait.conditions[&row.key], [ActivityCondition::LongRunning]);
        let measured =
            index.select_activity(&policy, true, |_| timing(Some(culprit_model::Counter::new(30_000)))).unwrap();
        assert_eq!(measured.conditions[&row.key], [ActivityCondition::LongRunning, ActivityCondition::Blocked]);
    }

    #[test]
    fn validate_checks_structure_without_requiring_unscoped_authority() {
        struct EntryOnly(ActivityKey);
        impl ActivityFrameEntry for EntryOnly {
            fn activity_key(&self) -> &ActivityKey {
                &self.0
            }
            fn entry_is_valid(&self) -> bool {
                self.0.is_valid()
            }
            fn is_kind(&self, _: crate::activity::SessionKind) -> bool {
                false
            }
        }
        let first = EntryOnly(ActivityKey {
            session: NativeActivityIdentity { id: "17".into(), generation: "first".into() },
            request: None,
            transaction: None,
        });
        assert!(ActivityIndex::validate([&first]).is_ok());
        let duplicate = ActivityIndex::validate([&first, &first]).err().unwrap();
        assert_eq!(CollectionStop::from_error(&duplicate), CollectionStop::InvalidPage);
        let mut changed_row = EntryOnly(first.0.clone());
        changed_row.0.session.generation = "second".into();
        let changed = ActivityIndex::validate([&first, &changed_row]).err().unwrap();
        assert_eq!(CollectionStop::from_error(&changed), CollectionStop::SourceChanged);
    }
}
