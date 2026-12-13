use super::{ReplicationQualificationHost, expanded_template};
use crate::{
    read::measurement::{MeasuredRead, assert_no_followup, shutdown_state},
    telemetry::replication::Reader,
    test_support::OwnedSourceFixture,
};
use culprit_model::{Result, SourceState, StateSourceCoverage};
use culprit_mssql_knowledge::replication::{ReplicationFrame, samples::OwnedSample};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use serde_json::{Value, json};
use std::time::Instant;

pub(super) struct NativeAgMember {
    pub(super) group_name: Option<String>,
    pub(super) is_local: Option<bool>,
    pub(super) is_primary: Option<bool>,
}

pub(super) struct NativeSummary {
    pub(super) context: NativeReadContext,
    pub(super) sources: Vec<StateSourceCoverage>,
    pub(super) rows_len: usize,
    pub(super) ag_members: Option<Vec<NativeAgMember>>,
}

impl NativeSummary {
    fn from_frame(frame: &ReplicationFrame) -> Self {
        let ag_members = frame
            .rows
            .iter()
            .map(|row| match &row.fact {
                OwnedSample::Availability(sample) => Some(NativeAgMember {
                    group_name: sample.group.as_ref().and_then(|group| group.name.clone()),
                    is_local: sample.is_local,
                    is_primary: sample.progress.is_primary,
                }),
                _ => None,
            })
            .collect::<Option<Vec<_>>>();
        Self { context: frame.context.clone(), sources: frame.sources.clone(), rows_len: frame.rows.len(), ag_members }
    }
}

pub(super) struct Capture<B> {
    pub(super) native: Option<NativeSummary>,
    pub(super) observation: Result<B>,
    pub(super) verification: Option<Result<bool>>,
    pub(super) shutdown: SourceShutdown,
    pub(super) scope: NativeReadContext,
    pub(super) accounting: Value,
    pub(super) queries: u32,
    pub(super) profile_elapsed_ms: f64,
    pub(super) source_elapsed_ms: f64,
    pub(super) close_elapsed_ms: f64,
}

pub(super) async fn open<H: ReplicationQualificationHost>(
    fixture: &OwnedSourceFixture,
    budget: CollectionBudget,
) -> Result<Reader<MeasuredRead>> {
    let limit = budget.max_snapshot_rows as usize;
    let io = crate::test_support::measured_read_with_receipt(
        fixture.pool.clone(),
        fixture.port,
        fixture.connection_config(&fixture.database, "culprit-cost-observer"),
        budget,
        H::read_work,
    )
    .await?;
    Ok(Reader::bind(
        io,
        culprit_mssql_knowledge::replication::reads::capture::Capture::new(limit, "127.0.0.1".into(), fixture.port),
    ))
}

pub(super) async fn capture<H: ReplicationQualificationHost>(
    fixture: &OwnedSourceFixture,
    budget: &CollectionBudget,
    host: &H,
) -> Result<Capture<H::Bound>> {
    let started = Instant::now();
    let mut reader = open::<H>(fixture, budget.clone()).await?;
    let scope = reader.session().scope().clone();
    let source_started = Instant::now();
    let raw = reader.observe().await;
    let native = raw.as_ref().ok().map(NativeSummary::from_frame);
    let observation = raw.and_then(|frame| host.bind_frame(frame));
    let verification = match &observation {
        Ok(_) => Some(reader.verify().await),
        Err(_) => None,
    };
    // Close precedes assertions, receipt publication and any later experiment.
    let close_started = Instant::now();
    let shutdown = reader.close().await;
    let close_elapsed_ms = close_started.elapsed().as_secs_f64() * 1000.0;
    let source_elapsed_ms = source_started.elapsed().as_secs_f64() * 1000.0;
    if shutdown == SourceShutdown::Unconfirmed
        || observation
            .as_ref()
            .err()
            .is_some_and(|error| CollectionStop::from_error(error) == CollectionStop::QueryLimit)
    {
        assert_no_followup(reader.fixture_session_mut()).await;
    }
    Ok(Capture {
        native,
        observation,
        verification,
        shutdown,
        scope,
        accounting: reader.session().report(),
        queries: reader.query_count(),
        profile_elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
        source_elapsed_ms,
        close_elapsed_ms,
    })
}

impl<B> Capture<B> {
    pub(super) fn assert_complete<H: ReplicationQualificationHost<Bound = B>>(
        &self,
        fixture: &OwnedSourceFixture,
        budget: &CollectionBudget,
        host: &H,
    ) {
        assert_eq!(self.shutdown, SourceShutdown::Quiescent);
        assert!(self.accounting["measurement_complete"].as_bool().unwrap_or(false), "{}", self.accounting);
        assert!(matches!(&self.verification, Some(Ok(true))));
        let native = self.native.as_ref().expect("native replication frame");
        assert_eq!(native.context.target, self.scope.target);
        assert_eq!(native.context.partition, self.scope.partition);
        assert!(self.scope.has_qualified_local_owner());
        assert_eq!(native.context.target.database().unwrap().database, fixture.database);
        assert!(native.rows_len <= budget.max_snapshot_rows as usize);
        assert!(self.queries <= budget.max_queries);
        assert_eq!(native.sources.len(), 1, "a boxed fixture cannot qualify MI or Azure Geo families");
        assert_eq!(
            native.sources[0].source,
            culprit_mssql_knowledge::replication::reads::Selection::AvailabilityGroup.source()
        );
        assert_eq!(native.sources[0].records as usize, native.rows_len);
        if native.rows_len == 0 {
            assert_eq!(native.sources[0].state, SourceState::Empty);
            assert!(native.sources[0].complete_scope, "known native absence differs from an unavailable interface");
        }
        assert!(native.ag_members.is_some(), "boxed replication frame only emits AvailabilityGroup rows");
        let observed =
            self.observation.as_ref().unwrap_or_else(|error| panic!("native replication read failed: {error:?}"));
        host.assert_complete(observed, &self.scope, &fixture.database, budget, &self.accounting);
    }

    pub(super) fn receipt<H: ReplicationQualificationHost<Bound = B>>(
        &self,
        label: &str,
        budget: &CollectionBudget,
        expected_ag: bool,
        host: &H,
    ) -> Value {
        let observed = self.observation.as_ref().ok().map(|frame| host.receipt_fields(frame));
        json!({
            "schema_version":1,"case":label,"recipe":host.recipe(),"tested_budget":budget,
            "scope":self.scope,"profile_including_preparation_client_elapsed_ms":self.profile_elapsed_ms,
            "source_with_observer_and_close_client_elapsed_ms":self.source_elapsed_ms,
            "close_client_elapsed_ms":self.close_elapsed_ms,
            "description":observed.as_ref().map(|(description, _, _)| description),
            "records":observed.as_ref().map(|(_, records, _)| records),
            "error":self.observation.as_ref().err().map(|error|error.code),
            "stopped":self.observation.as_ref().err().map(CollectionStop::from_error),
            "verified":self.verification.as_ref().and_then(|result|result.as_ref().ok()),
            "verification_error":self.verification.as_ref().and_then(|result|result.as_ref().err()).map(|error|error.code),
            "shutdown":shutdown_state(self.shutdown),"source_queries":self.queries,
            "published":false,
            "source_completion_usable":observed.is_some() && matches!(&self.verification,Some(Ok(true)))
                && self.shutdown==SourceShutdown::Quiescent,
            "expanded_ag_select_expected":expected_ag,
            "expanded_ag_select_exercised":expanded_template(&self.accounting).is_some(),
            "visible_ag_rows":observed.as_ref().map(|(_, _, count)| *count),
            "populated_ag_cost_qualified":false,"mi_geo_cost_qualified":false,
            "accounting":self.accounting,"production_admission":"unqualified",
            "native_cpu_io_cost_qualified":false,"cache_temperature":"uncontrolled",
        })
    }
}
