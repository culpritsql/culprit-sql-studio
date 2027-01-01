use super::*;
use crate::baseline_profile::baseline_profile_expectation;
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_model::{
    error::{Error, ErrorCode, Result},
    error_detail::CollectionStop,
    plan::digest,
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CollectionTarget, NativeReadContext, SourcePartition, SourceShutdown,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
struct ProfiledRead {
    original: Read,
    profile: culprit_read::NativeProfileGuard,
    active: Arc<AtomicBool>,
    retire_after: Option<usize>,
    generation: u64,
    change_connection_after: Option<usize>,
}
#[async_trait::async_trait]
impl QueryRead for ProfiledRead {
    fn connection_generation(&self) -> Option<u64> {
        Some(self.generation)
    }
    async fn query(&mut self, sql: &str, limit: usize) -> Result<Vec<Row>> {
        self.profile.check_connection(Some(self.generation))?;
        let result = self.original.query(sql, limit).await;
        if self.retire_after == Some(self.original.calls.len()) {
            self.active.store(false, Ordering::Release);
        }
        if self.change_connection_after == Some(self.original.calls.len()) {
            self.generation += 1;
        }
        result
    }
    async fn query_array_rows(
        &mut self,
        sql: &str,
        values: culprit_pgwire_host::ArrayParameter,
        limit: usize,
    ) -> Result<Vec<Row>> {
        self.profile.check_connection(Some(self.generation))?;
        let result = self.original.query_array_rows(sql, values, limit).await;
        if self.retire_after == Some(self.original.calls.len()) {
            self.active.store(false, Ordering::Release);
        }
        if self.change_connection_after == Some(self.original.calls.len()) {
            self.generation += 1;
        }
        result
    }
}
impl TimedQuery for ProfiledRead {
    fn shorten_statements(&mut self, _: std::time::Duration) {}
}
fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: culprit_postgres_knowledge::reads::Read::Activity.bounded(&CollectionBudget::default()),
    }
}
fn native(writable: bool) -> Read {
    let mut read = reader(vec![actor("11", "active", Some("2020-01-01T05:30:00.000000Z"))], true);
    for (phase, at) in [(0, "2020-01-01T06:00:00Z"), (3, "2020-01-01T06:00:00.200000Z")] {
        read.replies[phase] = Ok(vec![metadata_with_role(
            at,
            "2020-01-01T05:00:00Z",
            true,
            Some(Some(if writable { "f" } else { "t" })),
        )]);
    }
    read
}
async fn context(writable: bool) -> NativeReadContext {
    let capture = capture(&mut native(writable), "fixture.invalid", 5432, &request()).await.unwrap();
    capture.description.activity_read_context().unwrap()
}
fn profiled(expected: &NativeReadContext, writable: bool) -> (ProfiledRead, ReadProfile, Arc<AtomicBool>) {
    let active = Arc::new(AtomicBool::new(true));
    let flag = active.clone();
    let admission = baseline_profile_expectation(&request(), expected, move || flag.load(Ordering::Acquire));
    let profile = ReadProfile::bind(&request(), &admission).unwrap();
    (
        ProfiledRead {
            original: native(writable),
            profile: profile.guard.clone(),
            active: active.clone(),
            retire_after: None,
            generation: 1,
            change_connection_after: None,
        },
        profile,
        active,
    )
}
#[tokio::test]
async fn a_native_local_profile_reuses_five_reads_and_accepts_only_its_known_original_role_without_global_incarnation()
{
    for writable in [true, false] {
        let expected = context(writable).await;
        assert!(expected.target.database().unwrap().incarnation.is_none());
        let (mut reader, profile, _) = profiled(&expected, writable);
        let captured =
            capture_with_profile(&mut reader, "fixture.invalid", 5432, &request(), Some(&profile)).await.unwrap();
        assert_eq!(captured.description.activity_read_context().unwrap().database_writable, Some(writable));
        assert_eq!(reader.original.calls.len(), 5);
        assert_eq!(captured.records.len(), 1);
    }
}
#[tokio::test]
async fn wrong_database_member_process_or_role_and_missing_initial_owner_stop_before_the_population_query() {
    let original = context(true).await;
    for field in ["database", "member", "epoch", "role", "missing-owner"] {
        let mut expected = original.clone();
        match field {
            "database" => {
                let CollectionTarget::Database(database) = &mut expected.target else { unreachable!() };
                database.database = "another-original-database".into();
            }
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut expected.partition else {
                    unreachable!()
                };
                member.native.id = "foreign-native-member".into();
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut expected.partition else { unreachable!() };
                *epoch = Some("foreign-native-process".into());
            }
            "role" => expected.database_writable = Some(false),
            _ => (),
        }
        let (mut reader, profile, _) = profiled(&expected, true);
        if field == "missing-owner" {
            reader.original.replies[1] =
                Err(Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.unsupported")));
        }
        let failure =
            capture_with_profile(&mut reader, "fixture.invalid", 5432, &request(), Some(&profile)).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&failure), CollectionStop::SourceChanged, "{field}");
        assert_eq!(reader.original.calls.len(), 2, "{field}: authority only, never Activity population");
    }
}
#[tokio::test]
async fn retirement_between_the_five_original_reads_or_final_check_has_no_reactivation_or_partial_commit() {
    let original = context(true).await;
    for retire_after in 1..=5 {
        let (mut reader, profile, active) = profiled(&original, true);
        reader.retire_after = Some(retire_after);
        let failure =
            capture_with_profile(&mut reader, "fixture.invalid", 5432, &request(), Some(&profile)).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&failure), CollectionStop::SourceChanged);
        assert_eq!(reader.original.calls.len(), retire_after);
        active.store(true, Ordering::Release);
        assert!(profile.guard.ensure_active().is_err());
    }
}
#[tokio::test]
async fn held_transport_replacement_and_final_role_change_refuse_all_provisional_rows() {
    let original = context(true).await;
    let (mut reader, profile, _) = profiled(&original, true);
    reader.change_connection_after = Some(3);
    let failure =
        capture_with_profile(&mut reader, "fixture.invalid", 5432, &request(), Some(&profile)).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&failure), CollectionStop::SourceChanged);
    assert_eq!(reader.original.calls.len(), 3);
    let (mut reader, profile, _) = profiled(&original, true);
    reader.original.replies[3] =
        Ok(vec![metadata_with_role("2020-01-01T06:00:00.200000Z", "2020-01-01T05:00:00Z", true, Some(Some("t")))]);
    let failure =
        capture_with_profile(&mut reader, "fixture.invalid", 5432, &request(), Some(&profile)).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&failure), CollectionStop::SourceChanged);
    assert_eq!(reader.original.calls.len(), 4);
}

#[tokio::test]
async fn a_retired_actual_builtin_source_never_authenticates_or_runs_owned_set() {
    let active = Arc::new(AtomicBool::new(true));
    let flag = active.clone();
    let expected = context(true).await;
    let admission = baseline_profile_expectation(&request(), &expected, move || flag.load(Ordering::Acquire));
    let provider = crate::postgres::PostgresBinding::new(&culprit_protocol::connection::ConnectionSpec {
        engine: Some(engine_ids::POSTGRES),
        host: "no-native-dispatch.invalid".into(),
        database: Some("shop".into()),
        user: Some("monitor".into()),
        ..Default::default()
    })
    .unwrap();
    let mut source =
        provider.telemetry_source(TelemetryRequest::Profiled { request: &request(), profile: &admission }).unwrap();
    active.store(false, Ordering::Release);
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn native_route_retirement_cannot_authenticate_or_send_the_pending_setup_batch() {
    use culprit_protocol::connection::{ConnectionEndpoint, ConnectionTransport};
    use std::sync::atomic::AtomicUsize;
    struct RetiringRoute {
        active: Arc<AtomicBool>,
        calls: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl ConnectionTransport for RetiringRoute {
        async fn endpoint(&self, _: &str, _: u16) -> Result<ConnectionEndpoint> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            self.active.store(false, Ordering::Release);
            Ok(ConnectionEndpoint::new("127.0.0.1:9".parse().unwrap()))
        }
    }
    let active = Arc::new(AtomicBool::new(true));
    let flag = active.clone();
    let original = context(true).await;
    let admission = baseline_profile_expectation(&request(), &original, move || flag.load(Ordering::Acquire));
    let calls = Arc::new(AtomicUsize::new(0));
    let provider = crate::postgres::PostgresBinding::new(&culprit_protocol::connection::ConnectionSpec {
        engine: Some(engine_ids::POSTGRES),
        host: "no-native-dispatch.invalid".into(),
        database: Some("shop".into()),
        user: Some("monitor".into()),
        transport: Some(Arc::new(RetiringRoute { active, calls: calls.clone() })),
        ..Default::default()
    })
    .unwrap();
    let mut source =
        provider.telemetry_source(TelemetryRequest::Profiled { request: &request(), profile: &admission }).unwrap();
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

fn builtin_profiled(writable: bool) -> (ProfiledRead, ReadProfile, SourceProfileAdmission) {
    let recipe =
        crate::postgres::recipes::declarations().into_iter().find(|recipe| recipe.id == "postgres.activity").unwrap();
    let RecipeAdmission::BuiltinSafety(policy) = recipe.admission else { panic!() };
    let active = Arc::new(AtomicBool::new(true));
    let flag = active.clone();
    let admission =
        SourceProfileAdmission::for_builtin(digest(b"saved-pg-route"), *policy, None, request().budget, move || {
            flag.load(Ordering::Acquire)
        })
        .unwrap();
    assert!(admission.qualification().is_none());
    let profile = ReadProfile::bind(&request(), &admission).unwrap();
    (
        ProfiledRead {
            original: native(writable),
            profile: profile.guard.clone(),
            active,
            retire_after: None,
            generation: 1,
            change_connection_after: None,
        },
        profile,
        admission,
    )
}
#[tokio::test]
async fn builtin_activity_binds_the_actual_native_reader_without_any_measured_receipt_or_global_incarnation() {
    for writable in [true, false] {
        let (mut reader, profile, admission) = builtin_profiled(writable);
        let captured =
            capture_with_profile(&mut reader, "fixture.invalid", 5432, &request(), Some(&profile)).await.unwrap();
        let context = captured.description.activity_read_context().unwrap();
        assert!(context.has_qualified_local_owner());
        assert!(context.target.database().unwrap().incarnation.is_none());
        assert_eq!(context.database_writable, Some(writable));
        assert!(admission.matches_native_context(&context));
        assert!(admission.qualification().is_none());
        assert_eq!(reader.original.calls.len(), 5);
    }
}
#[tokio::test]
async fn builtin_activity_retires_at_every_existing_dispatch_and_never_heals_unknown_initial_or_changed_final_owner() {
    for retire_after in 1..=5 {
        let (mut reader, profile, _) = builtin_profiled(true);
        reader.retire_after = Some(retire_after);
        assert!(capture_with_profile(&mut reader, "fixture.invalid", 5432, &request(), Some(&profile)).await.is_err());
        assert_eq!(reader.original.calls.len(), retire_after);
        reader.active.store(true, Ordering::Release);
        assert!(profile.guard.ensure_active().is_err());
    }
    for missing in [true, false] {
        let (mut reader, profile, _) = builtin_profiled(true);
        if missing {
            reader.original.replies[1] =
                Err(Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.unsupported")));
        } else {
            reader.original.replies[3] = Ok(vec![metadata_with_role(
                "2020-01-01T06:00:00.200000Z",
                "2020-01-01T05:00:00Z",
                true,
                Some(Some("t")),
            )]);
        }
        assert!(capture_with_profile(&mut reader, "fixture.invalid", 5432, &request(), Some(&profile)).await.is_err());
        assert_eq!(reader.original.calls.len(), if missing { 2 } else { 4 });
    }
}
