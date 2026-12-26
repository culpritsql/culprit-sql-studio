//! Both PostgreSQL wire owners use the same session and replication projections.
//! Knowledge supplies the database facts. Core projects the native union and receipt clock.
use crate::evidence::{NativeProjection, NativeRange};
use crate::telemetry::{ActivityObservation, ReplicationObservation, SessionNativeContext};
use culprit_checks::views::session_census::client_groups::{SessionFacts, SessionTimes};
use culprit_postgres_knowledge::family::{
    replica_view,
    statement_report::{CountedServer, CounterPoint, Population},
};
use culprit_protocol::reports::session_census_report::SessionCensusField;

pub(super) struct SessionCensus;

impl super::NativeCensus for SessionCensus {
    fn census_participant_databases<'a>(
        &self,
        row: &'a ActivityObservation,
    ) -> (Option<&'a str>, Option<&'a str>, Option<&'a str>) {
        let Some(SessionNativeContext::Postgres(native)) =
            row.session_context.as_deref().and_then(|ctx| ctx.native.as_deref())
        else {
            return (None, None, None);
        };
        native.census_databases()
    }

    fn append_session_census_fields(&self, row: &ActivityObservation, fields: &mut Vec<SessionCensusField>) {
        if let Some(SessionNativeContext::Postgres(native)) =
            row.session_context.as_deref().and_then(|ctx| ctx.native.as_deref())
        {
            native.append_census_fields(fields, &row.key);
        }
    }

    fn project_session_client<'a>(&self, row: &'a ActivityObservation) -> Option<SessionFacts<'a>> {
        let context = row.session_context.as_deref()?;
        let SessionNativeContext::Postgres(native) = context.native.as_deref()? else {
            return None;
        };
        Some(crate::analysis::views::session_census::build_session_facts(
            row,
            context,
            native.client_database()?,
            SessionTimes::BackendUtc { started: &row.key.session.generation },
            None,
        ))
    }
}

/// The report of one read of the counters. `costs` puts the work that only this engine counts into the native union.
pub(super) fn project_retained<'a, Server: CountedServer>(
    counters: &'a super::SavedCounters<'a>,
    originals: &[&'a NativeProjection<'a>],
    rank: super::RankStatements<'_>,
    costs: impl Fn(Server::Costs) -> crate::NativeQueryCosts,
) -> culprit_model::Result<Option<crate::RetainedStatements>> {
    let Some(point) = counters.capture().and_then(CounterPoint::<Server>::guarded) else { return Ok(None) };
    let Some(selected) = counters.definitions::<NativeRange>(originals)? else { return Ok(None) };
    let preceding = selected.preceding().and_then(|roster| roster.capture()).and_then(CounterPoint::guarded);
    let Population { workload, ranked, costs: counted, limitations, partial, evidence } =
        point.project(selected.entries(), preceding, |identity| counters.entry_id(identity), rank)?;
    let query_evidence = selected.bind(evidence)?;
    let mut native = crate::WorkloadNative::default();
    for (position, own) in counted.into_iter().enumerate().filter_map(|(at, own)| Some((at, own?))) {
        native.queries.entry(position).or_default().costs = Some(costs(own));
    }
    let workload = native.join(workload)?;
    Ok(Some(crate::RetainedStatements { workload, ranked, limitations, partial, query_evidence }))
}

pub(super) fn describe_replication(row: &ReplicationObservation) -> Option<super::ReplicationDetails<'_>> {
    let (native, sample) = row.native_sample()?;
    Some((replica_view::explain(&native)?, Some(sample)))
}
