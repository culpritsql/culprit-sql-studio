//! Compose position-bound DocDB facts and the separately owned workload plans.
use culprit_model::SnapshotBase;
use culprit_yugabyte_knowledge::scan::{IndexPopulation, ScanFacts, YugabyteAcquisition, YugabyteWorkload};

use super::{Acquisition, SnapshotAcquisition, require_source_ownership};
use crate::model::{scan_request::RecordedScanRequest, snapshot_pair::workload_rows};
use crate::{
    IndexNative, Observation, ObservationBody, Snapshot, SnapshotNative, TableNative, facts::EngineFact,
    operations::IndexUsageScope,
};
use culprit_model::{error::Result, snapshot_options::SnapshotOptions};
use culprit_portable_roster::engine_ids;
use culprit_yugabyte_knowledge::evidence::YugabyteFact;

impl SnapshotAcquisition {
    pub fn from_yugabyte(input: YugabyteAcquisition, options: &SnapshotOptions) -> Result<Self> {
        options.require_default_workload_population()?;
        let scan_request = RecordedScanRequest::from_options(Some(options)).scan_request;
        Ok(Self(Acquisition::Yugabyte(Box::new(YugabytePending { input, scan_request }))))
    }
}

pub(super) struct YugabytePending {
    input: YugabyteAcquisition,
    scan_request: Option<culprit_model::resources::ScanRequestSummary>,
}

impl YugabytePending {
    pub(super) fn base(&self) -> &SnapshotBase {
        self.input.base()
    }

    pub(super) fn compose(self) -> Result<Snapshot> {
        let Self { input, scan_request } = self;
        let (base, facts) = input.into_parts();
        let mut fields = base.into_fields();
        let mut native = SnapshotNative::empty(engine_ids::YUGABYTE);
        let ScanFacts { workload, storage, index_population, node_resources, activity, terminations } = facts;
        let (workload, workload_native) = split_workload(workload)?;
        fields.workload = workload;
        fields.scan_request = scan_request;
        native.workload = workload_native;
        native.pressure = fields.pressure.as_ref().map(|_| Default::default());
        let (tables, indexes) = storage.into_parts();

        for (position, docdb) in tables {
            native.tables.insert(
                position,
                TableNative {
                    schema: docdb.schema,
                    name: docdb.name,
                    mssql: None,
                    hypertable: None,
                    docdb: Some(docdb.facts),
                },
            );
        }
        for (position, docdb) in indexes {
            native.indexes.insert(
                position,
                IndexNative {
                    schema: docdb.schema,
                    table: docdb.table,
                    name: docdb.name,
                    mssql: None,
                    contention: None,
                    docdb: Some(docdb.facts),
                },
            );
        }
        let usage_scope = match index_population {
            IndexPopulation::LocalMember => Some(IndexUsageScope::ConnectedMember),
            IndexPopulation::Unqualified => None,
            IndexPopulation::ObservedMembers => Some(IndexUsageScope::ObservedMembers),
        };
        if let Some(scope) = usage_scope {
            native.observations.push(Observation::database(
                culprit_model::coverage::sources::INDEXES,
                ObservationBody::IndexUsageScope(scope),
            ));
        }
        let scan_facts = [
            node_resources.map(|data| YugabyteFact::NodeResources(Box::new(data))),
            activity.map(|data| YugabyteFact::ActivityHistory(Box::new(data))),
            terminations.map(|data| YugabyteFact::TerminationHistory(Box::new(data))),
        ];
        for point in scan_facts.into_iter().flatten() {
            let fact = EngineFact::Yugabyte(point);
            let (source, scope) = fact.singleton_envelope().expect("the typed scan fact has a singleton source");
            native.observations.push(Observation::new(source.to_owned(), scope, ObservationBody::Engine(fact)));
        }
        require_source_ownership(&native)?;
        let base = SnapshotBase::assemble(fields, Default::default())?;
        Snapshot::from_parts(base, native)
    }
}

fn split_workload(
    workload: Option<YugabyteWorkload>,
) -> Result<(Option<culprit_model::workload::Workload>, crate::WorkloadNative)> {
    let mut native = crate::WorkloadNative::default();
    let workload = workload
        .map(|workload| {
            workload.try_map_queries(|position, query| {
                let (query, evidence) = split_statement(position, query)?;
                if let Some(evidence) = evidence {
                    native.queries.insert(position, evidence);
                }
                Ok(query)
            })
        })
        .transpose()?;
    Ok((workload, native))
}

fn split_statement(
    position: usize,
    query: culprit_yugabyte_knowledge::scan::YugabyteStatement,
) -> Result<(culprit_model::workload::QueryStat, Option<crate::QueryNative>)> {
    use crate::{QueryCostsNative, facts::yugabyte::bind_plan};
    use culprit_model::workload::{QueryCosts, QueryEvidence};
    let mut evidence = None;
    let portable = query.try_map_evidence(|id, plan_id, row| {
        let bound = workload_rows::split_plans(row.plan, row.plan_history, bind_plan, position, id, plan_id)?;
        let mut attached = bound.attachments;
        let costs = row.costs.map(|metrics| {
            attached.costs = Some(QueryCostsNative { docdb: Some(metrics), ..Default::default() });
            QueryCosts::default()
        });
        evidence = attached.into_evidence();
        Ok(QueryEvidence {
            plan: bound.direct,
            plan_history: bound.history,
            costs,
            plans: row.plans,
            waits: row.waits,
            temporary_work: row.temporary_work,
        })
    })?;
    Ok((portable, evidence))
}

#[cfg(test)]
mod tests {
    use super::{Result, split_workload};
    use culprit_model::plan::PlanKind;
    use culprit_model::workload::{PlanHistory, QueryEvidence};
    use culprit_yugabyte_knowledge::{plan_capture, statement_metrics::DocdbStatementMetrics};

    #[test]
    fn acquired_workload_binds_current_and_retained_storage_work_at_their_original_positions() {
        let draft: crate::SnapshotDraft =
            serde_json::from_str(include_str!("../../../../../../fixtures/yugabyte-demo.json")).unwrap();
        let mut workload = draft.checked_pair().unwrap().base().fields().workload.clone().unwrap();
        workload.queries.truncate(2);
        let ids = workload.queries.iter().map(|q| q.id.clone()).collect::<Vec<_>>();
        let plan = |requests| {
            plan_capture::parse(
                &format!(
                    r#"[{{"Plan":{{"Node Type":"Seq Scan","Relation Name":"orders","Total Cost":1,"Storage Table Read Requests":{requests}}}}}]"#
                ),
                PlanKind::Estimated,
                None,
            )
        };
        let acquired = workload
            .try_map_queries(|position, query| {
                query.try_map_evidence(|_, _, row| {
                    let selected = position == 1;
                    let plan_history = row
                        .plan_history
                        .map(|history| -> Result<_> {
                            Ok(PlanHistory {
                                source: history.source,
                                kind: history.kind,
                                note: history.note,
                                captured_plan_id: selected.then(|| row.plans[0].id.clone()),
                                captured_plan: selected.then(|| plan(7)).transpose()?,
                            })
                        })
                        .transpose()?;
                    Ok(QueryEvidence {
                        plan: selected.then(|| plan(0)).transpose()?,
                        plan_history,
                        costs: selected
                            .then(|| DocdbStatementMetrics { read_requests: Some(0.0), ..Default::default() }),
                        plans: row.plans,
                        waits: row.waits,
                        temporary_work: row.temporary_work,
                    })
                })
            })
            .unwrap();
        let (portable, native) = split_workload(Some(acquired)).unwrap();
        let workload = native.join(portable).unwrap().unwrap();
        assert_eq!(workload.queries.iter().map(|query| &query.id).collect::<Vec<_>>(), ids.iter().collect::<Vec<_>>());
        let absent = &workload.queries[0];
        assert!(absent.costs.is_none() && absent.plan.is_none());
        assert!(absent.plan_history.as_ref().unwrap().captured_plan.is_none());
        let selected = &workload.queries[1];
        let costs = selected.costs.as_ref().unwrap().docdb.as_ref().unwrap();
        assert_eq!(costs.read_requests, Some(0.0));
        assert_eq!(costs.write_requests, None);
        let retained = selected.plan_history.as_ref().unwrap();
        assert_eq!(retained.captured_plan_id.as_ref(), Some(&selected.plans[0].id));
        for (plan, expected) in
            [(selected.plan.as_ref().unwrap(), 0.0), (retained.captured_plan.as_ref().unwrap(), 7.0)]
        {
            let Some(culprit_portable_roster::AnyNativePlan::Yugabyte(facts)) = plan.native() else {
                panic!("missing DocDB measurements")
            };
            assert_eq!(facts.nodes[&plan.root.id].read_requests, Some(expected));
        }
    }
}
