//! Current SQL Server pool-native authority, clock and observed population.
use crate::facts::{
    MssqlFact,
    snapshot::{FactIn, OwnSource},
};
use culprit_model::{
    MeasurementScope, NativeIdentity, ResetMarker, Result, SharedResourceIdentity, SharedResourceKind,
    StateSourceCoverage,
    time::{ObservationBounds, SourceContinuity, canonical_time},
};
use culprit_protocol::{
    CollectionStop, CollectionTarget, DatasetFields, NativeReadContext, SourcePartition, StateSnapshotDescription,
    own_rows::HostRow, saved_report::OwnRead,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub mod history;
mod observation;
pub mod operational;
mod queries;
pub mod settings;
mod wait_counters;
pub use observation::*;
pub use queries::{
    SETTINGS_LAYOUT_SQL, current_pool_identity_query, pool_current_settings_query, pool_identity_query,
    pool_settings_membership_query,
};

pub const MSSQL_POOL_CURRENT_SOURCE: &str = "azure-pool-wait-counter-state";

pub fn is_mssql_pool_shared_target(target: &CollectionTarget) -> bool {
    matches!(target, CollectionTarget::Shared(pool) if pool.engine == crate::ID && pool.kind == SharedResourceKind::Pool)
}

/// Whose counters a read of a pool has. They live in the process that serves the pool and go with it. If the server
/// doesn't show when that process started, nobody can tell whether two reads reached the same one, and the read has only
/// the pool's name.
pub fn partition_of(pool: &SharedResourceIdentity, start: Option<&str>) -> SourcePartition {
    match start {
        Some(start) => SourcePartition::InstanceLocal { member: Some(pool.clone()), epoch: Some(start.to_owned()) },
        None => SourcePartition::Target,
    }
}

/// These native points bracket one current read; engine startup/reset and historical row ownership stay unknown.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlPoolCurrentPoint {
    pub pool: SharedResourceIdentity,
    pub member: NativeIdentity,
    /// Pool-local DMV database_id; never a sys.database_service_objectives catalog ID.
    pub database_id: u32,
    pub database_name: String,
    pub engine_edition: u32,
    #[serde(deserialize_with = "Option::deserialize")]
    pub native_tier: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub server_performance_state: Option<bool>,
    pub database_writable: bool,
    pub observed_at: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MssqlPoolScopeQualification {
    Qualified,
    UnqualifiedTier,
    VisibilityUnavailable,
}
impl MssqlPoolCurrentPoint {
    pub fn is_valid(&self) -> bool {
        crate::platform::EngineEdition::from_native(self.engine_edition.into())
            .is_ok_and(crate::platform::EngineEdition::is_azure_database)
            && self.pool.is_valid()
            && self.pool.engine == crate::ID
            && self.pool.kind == SharedResourceKind::Pool
            && self.pool.namespace.id == self.member.id
            && self.pool.namespace.qualifiers.len() == 1
            && self.pool.namespace.qualifiers.get("kind").map(String::as_str) == Some("azure-sql-logical-server")
            && self.pool.native.qualifiers.is_empty()
            && self.member.is_valid()
            && self.member.qualifiers.len() == 2
            && ["logical_database_guid", "physical_database_guid"]
                .into_iter()
                .all(|name| self.member.qualifiers.get(name).is_some_and(|guid| crate::authority::native_guid(guid)))
            && self.database_id > 0
            && self.database_id <= i32::MAX as u32
            && !self.database_name.trim().is_empty()
            && self.database_name.encode_utf16().count() <= 128
            && !self.database_name.chars().any(char::is_control)
            && self
                .native_tier
                .as_ref()
                .is_none_or(|tier| !tier.trim().is_empty() && tier.len() <= 128 && !tier.chars().any(char::is_control))
            && self.observed_at.len() <= 64
            && canonical_time(&self.observed_at).is_ok()
    }
    /// Native protocol labels, never translated wording or an EngineEdition-only scope guess.
    pub fn scope_qualification(&self) -> MssqlPoolScopeQualification {
        if !matches!(
            self.native_tier.as_deref(),
            Some("General Purpose" | "Business Critical" | "Basic" | "Standard" | "Premium")
        ) {
            return MssqlPoolScopeQualification::UnqualifiedTier;
        }
        if self.server_performance_state != Some(true) {
            return MssqlPoolScopeQualification::VisibilityUnavailable;
        }
        MssqlPoolScopeQualification::Qualified
    }
    pub fn same_membership(&self, other: &Self) -> bool {
        self.is_valid()
            && other.is_valid()
            && self.pool == other.pool
            && self.member == other.member
            && self.database_id == other.database_id
            && self.database_name == other.database_name
            && self.engine_edition == other.engine_edition
            && self.native_tier == other.native_tier
            && self.server_performance_state == other.server_performance_state
            && self.database_writable == other.database_writable
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlPoolCurrentAuthority {
    pub before: MssqlPoolCurrentPoint,
    pub after: MssqlPoolCurrentPoint,
    /// Present only for the explicit current operational pool profile. Wait-only reads do not acquire it.
    #[serde(deserialize_with = "Option::deserialize")]
    pub native: Option<Box<MssqlPoolNativeAuthority>>,
    /// The start of the process whose waits these are, if a readable copy answered. The primary's belong to the pool.
    #[serde(deserialize_with = "Option::deserialize")]
    pub process: Option<String>,
}
impl MssqlPoolCurrentAuthority {
    /// Whether the capture is the read of this pool.
    pub fn fits_capture<D: From<crate::dataset::MssqlDataset> + PartialEq>(
        &self,
        source: &impl culprit_protocol::source_observation::CollectionSource,
        snapshot: &culprit_protocol::StateSnapshotDescription<culprit_protocol::DatasetFields<D>>,
    ) -> bool {
        let (target, partition) = source.target_partition();
        self.matches_original(target, source.source_name(), partition, source.continuity())
            && self.matches_snapshot(snapshot)
    }

    pub fn matches_snapshot<D: From<crate::dataset::MssqlDataset> + PartialEq>(
        &self,
        snapshot: &culprit_protocol::StateSnapshotDescription<culprit_protocol::DatasetFields<D>>,
    ) -> bool {
        snapshot.is_valid()
            && snapshot.dataset == self.snapshot_dataset()
            && self.matches_read(&snapshot.sources, snapshot.records, &snapshot.observed_from, &snapshot.observed_until)
    }

    pub fn snapshot_dataset<D: From<crate::dataset::MssqlDataset>>(&self) -> culprit_protocol::DatasetFields<D> {
        if self.native.is_some() {
            culprit_protocol::DatasetFields::Operational
        } else {
            culprit_protocol::DatasetFields::Native(D::from(crate::dataset::MssqlDataset::WaitCounters))
        }
    }

    pub fn wait_limitations(&self) -> [culprit_model::i18n::Message; 2] {
        use culprit_model::{i18n::MessageValue, message};
        let unknown = || message!("view.database_properties.unknown").into();
        let tier = self.before.native_tier.as_deref().map_or_else(unknown, MessageValue::name);
        let scope = match self.before.scope_qualification() {
            MssqlPoolScopeQualification::Qualified => {
                message!("view.pool_waits.scope", tier = tier)
            }
            MssqlPoolScopeQualification::UnqualifiedTier => {
                message!("view.pool_waits.tier_unqualified", tier = tier)
            }
            MssqlPoolScopeQualification::VisibilityUnavailable => {
                message!("view.pool_waits.visibility_unavailable")
            }
        };
        [scope, message!("view.pool_waits.original")]
    }

    pub fn partition(&self) -> SourcePartition {
        let start = self.native.as_ref().and_then(|native| native.before.start());
        partition_of(&self.before.pool, start.or(self.process.as_deref()))
    }

    pub fn matches_original(
        &self,
        target: &CollectionTarget,
        source: &str,
        partition: &SourcePartition,
        continuity: &SourceContinuity,
    ) -> bool {
        let expected = if self.native.is_some() { MSSQL_POOL_OPERATIONAL_SOURCE } else { MSSQL_POOL_CURRENT_SOURCE };
        source == expected
            && *partition == self.partition()
            && *continuity == SourceContinuity::Unverified
            && matches!(target, CollectionTarget::Shared(pool) if pool == &self.before.pool)
    }

    pub fn accepts_wait_counter(&self, source: &str, scope: MeasurementScope, reset: &ResetMarker) -> bool {
        self.before.scope_qualification() == MssqlPoolScopeQualification::Qualified
            && source == crate::read_sources::activity::WAITS.id
            && scope == MeasurementScope::Pool
            && *reset == ResetMarker::Unknown
    }

    pub fn is_valid(&self) -> bool {
        self.before.same_membership(&self.after)
            && ObservationBounds::new(&self.before.observed_at, &self.after.observed_at).is_some()
            && match (&self.native, &self.process) {
                (Some(native), None) => native.is_valid_for(&self.before),
                (None, Some(start)) => !self.before.database_writable && culprit_model::valid_digest(start),
                (None, None) => self.before.database_writable,
                (Some(_), Some(_)) => false,
            }
    }
    pub fn accepts_sources(&self, sources: &[StateSourceCoverage]) -> bool {
        if let Some(native) = &self.native {
            return native.accepts_sources(sources);
        }
        sources.len() == 1
            && sources[0].is_valid()
            && sources[0].source == crate::read_sources::activity::WAITS.id
            && (self.before.scope_qualification() == MssqlPoolScopeQualification::Qualified
                || sources[0].records == 0
                    && sources[0].state == culprit_model::SourceState::Unavailable
                    && !sources[0].complete_scope)
    }

    pub fn matches_read(&self, sources: &[StateSourceCoverage], records: u32, from: &str, until: &str) -> bool {
        if !self.is_valid()
            || !self.accepts_sources(sources)
            || ObservationBounds::new(&self.before.observed_at, from).is_none()
            || canonical_time(&self.after.observed_at).ok() != canonical_time(until).ok()
        {
            return false;
        }
        self.native.is_some()
            || self.before.scope_qualification() == MssqlPoolScopeQualification::Qualified
            || records == 0
                && sources[0].records == 0
                && sources[0].state == culprit_model::SourceState::Unavailable
                && !sources[0].complete_scope
    }

    pub fn matches_context(&self, context: &NativeReadContext) -> bool {
        self.is_valid()
            && context.is_valid()
            && context.partition == self.partition()
            && context.target == CollectionTarget::Shared(self.before.pool.clone())
            && context.database_writable == Some(self.before.database_writable)
            && ObservationBounds::new(&self.before.observed_at, &context.observed_from).is_some()
            && canonical_time(&self.after.observed_at).ok() == canonical_time(&context.observed_until).ok()
    }
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

/// The pool that a capture asked about. `None` for a capture that asked about something else.
pub fn recorded_authority<Source: OwnSource>(source: &Source) -> Result<Option<&MssqlPoolCurrentAuthority>> {
    let scope: Option<&FactIn<Source::Row>> = source.lend();
    let target = source.target_partition().0;
    proven_authority(scope, source.operational_header(), target, |authority, snapshot| {
        authority.fits_capture(source, snapshot)
    })
}

/// The same for a capture that the host lends.
pub fn lent_authority<'a, Row: HostRow>(
    read: &OwnRead<'a, FactIn<Row>>,
) -> Result<Option<&'a MssqlPoolCurrentAuthority>> {
    let NativeReadContext { target, partition, .. } = &read.context;
    proven_authority(read.scope, Some(&read.header()), target, |authority, snapshot| {
        authority.matches_original(target, read.source, partition, read.continuity)
            && authority.matches_snapshot(snapshot)
    })
}

fn proven_authority<'a, Request, Source, Row, D: PartialEq>(
    scope: Option<&'a MssqlFact<Request, Source, Row>>,
    snapshot: Option<&StateSnapshotDescription<DatasetFields<D>>>,
    target: &CollectionTarget,
    fits: impl FnOnce(&MssqlPoolCurrentAuthority, &StateSnapshotDescription<DatasetFields<D>>) -> bool,
) -> Result<Option<&'a MssqlPoolCurrentAuthority>> {
    let (Some(MssqlFact::MssqlPoolCurrentScope { authority }), Some(snapshot)) = (scope, snapshot) else {
        let needs_a_pool = snapshot.is_some_and(|snapshot| snapshot.dataset == DatasetFields::Operational)
            && is_mssql_pool_shared_target(target);
        return if needs_a_pool {
            Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
        } else {
            Ok(None)
        };
    };
    if !fits(authority, snapshot) {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(Some(authority))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FROM: &str = "2026-01-01T00:00:00Z";
    const UNTIL: &str = "2026-01-01T00:00:01Z";

    fn authority() -> MssqlPoolCurrentAuthority {
        fixture::authority(FROM, UNTIL)
    }

    #[test]
    fn the_counters_of_a_pool_belong_to_the_process_that_was_read() {
        let read = fixture::of_process(FROM, UNTIL, Some("start"));
        let own = CollectionTarget::Shared(read.before.pool.clone());
        let accepts = |partition: &SourcePartition| {
            let context = NativeReadContext {
                target: own.clone(),
                partition: partition.clone(),
                observed_from: FROM.into(),
                observed_until: UNTIL.into(),
                database_writable: Some(true),
            };
            let continuity = SourceContinuity::Unverified;
            let of_capture = read.matches_original(&own, MSSQL_POOL_OPERATIONAL_SOURCE, partition, &continuity);
            assert_eq!(of_capture, read.matches_context(&context), "{partition:?}");
            of_capture
        };
        let start = read.native.as_ref().unwrap().before.start();
        assert_eq!(read.partition().epoch_for_member(&read.before.pool), start);
        assert!(accepts(&read.partition()));
        let restarted = fixture::of_process(FROM, UNTIL, Some("another start")).partition();
        for other in [SourcePartition::Target, restarted] {
            assert!(!accepts(&other), "{other:?}");
        }
        let hidden = fixture::of_process(FROM, UNTIL, None);
        assert_eq!(hidden.partition(), SourcePartition::Target, "nobody knows whose process it was");
    }

    /// Between the two looks the database can move to another server, or to another tier. Then nobody knows whose waits these
    /// are.
    #[test]
    fn the_waits_of_a_pool_need_the_same_member_before_and_after() {
        type Change = fn(&mut MssqlPoolCurrentAuthority);
        let start = || Some(culprit_model::plan::digest(b"start"));
        let valid = |change: Change| {
            let mut authority = authority();
            change(&mut authority);
            authority.is_valid()
        };
        assert!(valid(|_| ()));
        for (why, change) in [
            ("another database", (|read| read.after.database_name = "another".into()) as Change),
            ("another tier", |read| read.after.native_tier = Some("Business Critical".into())),
            ("nobody knows the database", |read| read.after.database_id = 0),
            ("the second look came first", |read| read.after.observed_at = "2025-12-31T23:59:59Z".into()),
        ] {
            assert!(!valid(change), "{why}");
        }

        // Each readable copy counts for itself, so it has to say which run of it counted. The primary counts for the pool.
        let of_a_copy = |writable, process| {
            let mut authority = authority();
            authority.process = process;
            (authority.before.database_writable, authority.after.database_writable) = (writable, writable);
            authority.is_valid()
        };
        assert!(of_a_copy(false, start()) && of_a_copy(true, None));
        for (writable, process) in [(true, start()), (false, None), (false, Some("no digest".into()))] {
            assert!(!of_a_copy(writable, process.clone()), "{writable} {process:?}");
        }
    }

    #[test]
    fn the_waits_of_a_pool_are_taken_only_from_its_own_read() {
        let authority = authority();
        let own = CollectionTarget::Shared(authority.before.pool.clone());
        let accepted = |target: &_, source, partition: &_| {
            authority.matches_original(target, source, partition, &SourceContinuity::Unverified)
        };
        assert!(accepted(&own, MSSQL_POOL_CURRENT_SOURCE, &SourcePartition::Target));
        assert!(!accepted(&own, MSSQL_POOL_OPERATIONAL_SOURCE, &SourcePartition::Target));
        let one_server = SourcePartition::InstanceLocal { member: None, epoch: None };
        assert!(!accepted(&own, MSSQL_POOL_CURRENT_SOURCE, &one_server));
        let mut other = authority.before.pool.clone();
        other.native = NativeIdentity::new("another pool");
        let other = CollectionTarget::Shared(other);
        assert!(!accepted(&other, MSSQL_POOL_CURRENT_SOURCE, &SourcePartition::Target));
    }

    /// A capture has the waits of this pool only if its target and its snapshot both say so.
    #[test]
    fn a_capture_of_another_pool_or_dataset_isnt_the_read_of_this_one() {
        use crate::dataset::MssqlDataset;
        use culprit_protocol::{DatasetFields, StateSnapshotDescription, own_rows::test_support::SavedRead};

        let authority = authority();
        let capture = SavedRead::<MssqlDataset> {
            target: CollectionTarget::Shared(authority.before.pool.clone()),
            partition: SourcePartition::Target,
            source: MSSQL_POOL_CURRENT_SOURCE.into(),
            snapshot: StateSnapshotDescription {
                dataset: authority.snapshot_dataset(),
                observed_from: "2026-01-01T00:00:00.5Z".into(),
                observed_until: "2026-01-01T00:00:01Z".into(),
                records: 0,
                sources: vec![StateSourceCoverage::observed(crate::read_sources::activity::WAITS.id.into(), 0, true)],
            },
            continuity: SourceContinuity::Unverified,
            bare: false,
        };
        let fits = |capture: &SavedRead<MssqlDataset>| authority.fits_capture(capture, &capture.snapshot);
        assert!(fits(&capture));
        let mut other = capture.clone();
        other.target = CollectionTarget::Shared(SharedResourceIdentity {
            native: NativeIdentity::new("another pool"),
            ..authority.before.pool.clone()
        });
        assert!(!fits(&other));
        let mut other = capture;
        other.snapshot.dataset = DatasetFields::Jobs;
        assert!(!fits(&other));
    }

    #[test]
    fn a_read_of_a_pool_lies_between_the_two_looks_at_its_member() {
        let authority = authority();
        let context = NativeReadContext {
            target: CollectionTarget::Shared(authority.before.pool.clone()),
            partition: SourcePartition::Target,
            observed_from: "2026-01-01T00:00:00.5Z".into(),
            observed_until: "2026-01-01T00:00:01Z".into(),
            database_writable: Some(true),
        };
        let accepted = |change: fn(&mut NativeReadContext)| {
            let mut context = context.clone();
            change(&mut context);
            authority.matches_context(&context)
        };
        assert!(accepted(|_| ()));
        assert!(!accepted(|context| context.database_writable = Some(false)));
        assert!(!accepted(|context| context.database_writable = None));
        assert!(!accepted(|context| context.observed_from = "2025-12-31T23:59:59Z".into()));
        assert!(!accepted(|context| context.observed_until = "2026-01-01T00:00:02Z".into()));
        assert!(!accepted(|context| {
            let CollectionTarget::Shared(pool) = &mut context.target else { unreachable!() };
            pool.native = NativeIdentity::new("another pool");
        }));
    }
}
