//! A waiting backend, bound to PostgreSQL without the host's multi-engine session union.
use super::{context, receipt};
use crate::{
    family::activity_point::{BackendSample, bind_backend},
    fixtures::{cache_rows::cache_row_at, scripted::AT},
    reads::native::activity,
    relation_locks::PostgresLockPoint,
    transaction_metadata::{
        POSTGRES_TRANSACTION_METADATA_SOURCE, TransactionMetadataWait, continuation::TransactionMetadataContinuation,
    },
};
use culprit_model::{ActivityKey, EngineId, NativeIdentity, Profile};
use culprit_postgres_portable::PROFILE;
use culprit_protocol::{
    NativeRecordIdentity,
    activity::{
        ActivityRequestFocus, ActivitySessionContext, NativeSessionDetails, QueryMemory, RequestPoint, RequestSession,
        RunKey, RunningRequest, TransactionLog,
    },
    own_rows::Lends,
};

#[derive(Clone, PartialEq, ts_rs::TS)]
pub(crate) struct Backend(BackendSample);
pub(crate) type Point = RequestPoint<Backend, PostgresLockPoint>;
/// A fact of a host that keeps its requests like this.
pub(crate) type Fact = crate::facts::PostgresFact<
    (),
    (),
    Point,
    culprit_protocol::activity::ActivityRequestFocus<Point>,
    culprit_model::native_counters::NativeCounterSet,
    culprit_model::replication::NativeReplicationSample,
>;

impl NativeSessionDetails for Backend {
    fn fits_engine(&self, engine: &EngineId) -> bool {
        self.0.fits_engine(engine)
    }
    fn is_valid_in<Host>(&self, context: &ActivitySessionContext<Host>, key: &ActivityKey, idle: bool) -> bool {
        self.0.is_valid_in(context, key, idle)
    }
    fn has_established_generation(&self, key: &ActivityKey) -> bool {
        self.0.has_established_generation(key)
    }
    fn open_transaction(&self) -> Option<&str> {
        self.0.open_transaction()
    }
    fn history_name(&self) -> Option<NativeIdentity> {
        self.0.history_name()
    }
    fn remembers_ended_work(&self) -> bool {
        self.0.remembers_ended_work()
    }
    fn plan_id(&self) -> Option<&str> {
        self.0.plan_id()
    }
    fn run_keys(&self, request: RunningRequest<'_>) -> Vec<RunKey> {
        self.0.run_keys(request)
    }
    fn query_memory(&self) -> Option<&[QueryMemory]> {
        self.0.query_memory()
    }
    fn transaction_log(&self) -> Option<TransactionLog> {
        self.0.transaction_log()
    }
    fn works_for(
        &self,
    ) -> Option<(
        culprit_model::derived_diagnosis::DerivedPartKind,
        culprit_protocol::derived_diagnosis::responsibility::PartName,
    )> {
        self.0.works_for()
    }
    fn hide_for_sharing(&mut self) {
        self.0.hide_for_sharing()
    }
}

impl RequestSession for Backend {
    fn profile_for_engine(engine: &EngineId) -> Option<&'static Profile> {
        (*engine == crate::ID).then_some(&PROFILE)
    }
    fn waits_between_statements(_: &EngineId) -> bool {
        false
    }
    fn reads_one_as_a_chain(engine: &EngineId) -> bool {
        *engine == crate::ID
    }
}

impl Lends<BackendSample> for Backend {
    fn lend(&self) -> Option<&BackendSample> {
        Some(&self.0)
    }
}

pub(crate) fn continuation(previous_key: String) -> TransactionMetadataContinuation<Point> {
    let at = "2026-11-15T10:01:00.000003Z";
    let row = cache_row_at(Some("0"), Some("false"), at);
    let mut frame = activity::ActivityFrame::of(at.into(), vec![activity::decode_row(row, "16384").unwrap()]);
    activity::transaction_metadata::classify(&mut frame);
    let original = bind_backend(frame.observations().pop().unwrap(), Backend, std::convert::identity);
    let observed = context(AT);
    let request = ActivityRequestFocus {
        parent: receipt("later", NativeRecordIdentity::Activity(original.key.clone())),
        target: observed.target,
        partition: observed.partition,
        database_writable: observed.database_writable,
        source: "postgres-activity".into(),
        epoch: Some("generation".into()),
        original_observed_at: at.into(),
        statement_identity: original.statement_identity.clone(),
        original,
    };
    assert!(request.is_valid());
    let previous = receipt(
        "result",
        NativeRecordIdentity::Operational { source: POSTGRES_TRANSACTION_METADATA_SOURCE.into(), key: previous_key },
    );
    let continuation = TransactionMetadataContinuation {
        previous,
        request: Box::new(request),
        mechanism: TransactionMetadataWait::Subtransaction,
    };
    assert!(continuation.is_valid());
    continuation
}
