use super::*;
use culprit_mssql_knowledge::activity::reads::held::fixture::{FakeRead, baseline_reader, replace};
use culprit_mssql_knowledge::activity::reads::held::fixture::{authority, metadata};
use culprit_mssql_knowledge::session::SqlServerSession;
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};
use culprit_read::{NativeProfileApproval, NativeProfileGuard};
use std::sync::atomic::{AtomicBool, Ordering};

struct ScriptedMeasuredProfile {
    expected: NativeReadContext,
    active: Arc<AtomicBool>,
}

impl NativeProfileApproval for ScriptedMeasuredProfile {
    fn approval_is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    fn matches_native_context(&self, observed: &NativeReadContext) -> bool {
        observed.is_valid()
            && observed.target == self.expected.target
            && observed.partition == self.expected.partition
            && observed.database_writable == self.expected.database_writable
    }
}

struct ProfiledRead {
    original: FakeRead,
    profile: NativeProfileGuard,
    active: Arc<AtomicBool>,
    retire_after: Option<usize>,
    generation: u64,
    change_connection_after: Option<usize>,
}
#[async_trait::async_trait]
impl SqlServerSession for ProfiledRead {
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        culprit_protocol::recipes::ReadUse::EVERYTHING
    }
    fn engine(&self) -> culprit_model::Engine {
        crate::conn::standalone_owner()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<Vec<Rec>> {
        self.profile.check_connection(Some(self.generation)).map_err(ReadError::Source)?;
        let result = self.original.query(sql, parameters, limit).await;
        if self.retire_after == Some(self.original.calls.len()) {
            self.active.store(false, Ordering::Release);
        }
        if self.change_connection_after == Some(self.original.calls.len()) {
            self.generation += 1;
        }
        result
    }
    fn queries(&self) -> u32 {
        self.original.queries()
    }
    fn connection_generation(&self) -> Option<u64> {
        Some(self.generation)
    }
    async fn close(&mut self) -> SourceShutdown {
        self.original.close().await
    }
}

impl NativeRead for ProfiledRead {}
fn context(writable: bool) -> NativeReadContext {
    let row = authority(&replace(
        &metadata(0),
        &[
            ("observed_at", Val::Text("2020-01-01T05:59:59Z".into())),
            ("updateability", Val::Text(if writable { "READ_WRITE" } else { "READ_ONLY" }.into())),
        ],
    ));
    let context =
        culprit_mssql_knowledge::activity::reads::held::database_context::fixture::test_azure_authority(&row).unwrap();
    context.completed(&context).unwrap()
}
fn budget() -> CollectionBudget {
    crate::capture_budgets::bounded("mssql.activity", &CollectionBudget::default())
}
fn profiled(
    expected: NativeReadContext,
    writable: bool,
) -> (ActivityReader<ProfiledRead>, crate::activity::ActivityApproval, Arc<AtomicBool>) {
    let active = Arc::new(AtomicBool::new(true));
    let profile = NativeProfileGuard::new(Arc::new(ScriptedMeasuredProfile { expected, active: active.clone() }));
    let native = replace(
        &metadata(42),
        &[("updateability", Val::Text(if writable { "READ_WRITE" } else { "READ_ONLY" }.into()))],
    );
    let mut original = baseline_reader(vec![native]).fixture_parts().0;
    // The existing factory's authority bounds must retain that same known native role.
    for index in [0, 2] {
        let row = original.replies[index].as_ref().unwrap()[0].clone();
        original.replies[index] = Ok(vec![replace(
            &row,
            &[("updateability", Val::Text(if writable { "READ_WRITE" } else { "READ_ONLY" }.into()))],
        )]);
    }
    let io = ProfiledRead {
        original,
        profile: profile.clone(),
        active: active.clone(),
        retire_after: None,
        generation: 1,
        change_connection_after: None,
    };
    (
        ActivityReader::new(
            io,
            ReadOptions { budget: budget(), identity: IdentityDetail::AzureDatabase },
            "fixture.invalid".into(),
            1433,
        ),
        crate::activity::ActivityApproval::Measured(profile),
        active,
    )
}
#[tokio::test]
async fn exact_profile_reuses_the_original_four_reads_and_preserves_writable_or_readonly_native_role() {
    for writable in [true, false] {
        let (mut reader, profile, _) = profiled(context(writable), writable);
        let pending =
            capture::PendingActivityFrame::begin_profiled_census(&mut reader, &profile.binding()).await.unwrap();
        let completed = pending.finish(&mut reader).await.unwrap();
        assert_eq!(completed.snapshot.database_writable, Some(writable));
        assert_eq!(reader.query_count(), 4);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert_eq!(reader.session().original.closed, 1);
    }
}
#[tokio::test]
async fn a_foreign_native_profile_or_unknown_role_stops_before_activity_population() {
    for field in ["database", "member", "epoch", "role", "unknown-role"] {
        let mut expected = context(true);
        match field {
            "database" => {
                let CollectionTarget::Database(db) = &mut expected.target else { unreachable!() };
                db.incarnation = Some("foreign-original-logical-db".into());
            }
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut expected.partition else {
                    unreachable!()
                };
                member.native.id = "foreign-original-member".into();
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut expected.partition else { unreachable!() };
                *epoch = Some("foreign-original-epoch".into());
            }
            "role" => expected.database_writable = Some(false),
            _ => (),
        }
        let (mut reader, profile, _) = profiled(expected, true);
        if field == "unknown-role" {
            let row = reader.session().original.replies[0].as_ref().unwrap()[0].clone();
            reader.fixture_session_mut().original.replies[0] = Ok(vec![replace(&row, &[("updateability", Val::Null)])]);
        }
        let error =
            capture::PendingActivityFrame::begin_profiled_census(&mut reader, &profile.binding()).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{field}");
        assert_eq!(reader.query_count(), 1, "{field}: no population or final query");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn retirement_between_authority_population_or_final_work_never_commits_or_heals_on_reactivation() {
    for retire_after in [1, 2, 3, 4] {
        let (mut reader, profile, active) = profiled(context(true), true);
        reader.fixture_session_mut().retire_after = Some(retire_after);
        let result = async {
            capture::PendingActivityFrame::begin_profiled_census(&mut reader, &profile.binding())
                .await?
                .finish(&mut reader)
                .await
        }
        .await;
        assert_eq!(CollectionStop::from_error(&result.err().unwrap()), CollectionStop::SourceChanged);
        assert_eq!(reader.query_count(), retire_after as u32);
        active.store(true, Ordering::Release);
        assert!(profile.guard().ensure_active().is_err());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert_eq!(reader.session().original.closed, 1);
    }
}
#[tokio::test]
async fn a_retired_held_connection_is_not_replaced_before_the_next_internal_dispatch() {
    let (mut reader, profile, _) = profiled(context(true), true);
    reader.fixture_session_mut().change_connection_after = Some(3);
    let pending = capture::PendingActivityFrame::begin_profiled_census(&mut reader, &profile.binding()).await.unwrap();
    let error = pending.finish(&mut reader).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(reader.query_count(), 3);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn an_unconfirmed_original_close_is_not_healed_by_profile_retirement() {
    let (mut reader, profile, _) = profiled(context(true), true);
    reader.fixture_session_mut().retire_after = Some(3);
    reader.fixture_session_mut().original.shutdown = SourceShutdown::Unconfirmed;
    let pending = capture::PendingActivityFrame::begin_profiled_census(&mut reader, &profile.binding()).await.unwrap();
    assert!(pending.finish(&mut reader).await.is_err());
    assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(reader.session().original.closed, 1);
}
#[test]
fn retirement_prevents_the_actual_owned_setup_recorder_from_charging_or_dispatching_set() {
    let active = Arc::new(AtomicBool::new(true));
    let profile =
        NativeProfileGuard::new(Arc::new(ScriptedMeasuredProfile { expected: context(true), active: active.clone() }));
    let setup = crate::read::qualification::SetupWork::for_profile(profile);
    active.store(false, Ordering::Release);
    assert!(setup.begin("SET LOCK_TIMEOUT 2000").is_err());
    assert_eq!(setup.snapshot().0, 0);
}
