//! Join YugabyteDB's storage facts, plans and history to the snapshot of a finished scan.
use crate::yugabyte::interactive::bind_plan;
use culprit_core::{
    IndexNative, NativeIndexFacts, NativeQueryCosts, NativeTableFacts, Observation, ObservationBody, Snapshot,
    SnapshotAcquisition, SnapshotNative, TableNative, WorkloadNative, adapter_capture, facts::EngineFact,
};
use culprit_model::{
    SnapshotBase,
    coverage::sources::INDEXES,
    error::Result,
    snapshot_options::{RecordedScanRequest, SnapshotOptions},
    workload::Workload,
};
use culprit_yugabyte_knowledge::{
    ID,
    evidence::YugabyteFact,
    scan::{ScanFacts, YugabyteAcquisition, YugabyteWorkload},
};

pub(crate) fn bind(input: YugabyteAcquisition, options: &SnapshotOptions) -> Result<SnapshotAcquisition> {
    options.require_default_workload_population()?;
    let (base, facts) = input.into_parts();
    let mut fields = base.into_fields();
    let mut native = SnapshotNative::empty(ID);
    let ScanFacts { workload, storage, index_population, node_resources, activity, terminations, checked } = facts;
    (fields.workload, native.workload) = split_workload(workload)?;
    fields.scan_request = RecordedScanRequest::from_options(Some(options)).scan_request;
    native.pressure = fields.pressure.as_ref().map(|_| Default::default());
    let (tables, indexes) = storage.into_parts();

    for (position, docdb) in tables {
        native.tables.insert(
            position,
            TableNative { schema: docdb.schema, name: docdb.name, facts: NativeTableFacts::from(docdb.facts) },
        );
    }
    for (position, docdb) in indexes {
        native.indexes.insert(
            position,
            IndexNative {
                schema: docdb.schema,
                table: docdb.table,
                name: docdb.name,
                facts: NativeIndexFacts::from(docdb.facts),
            },
        );
    }
    if let Some(scope) = index_population.usage_scope() {
        native.observations.push(Observation::database(INDEXES, ObservationBody::IndexUsageScope(scope)));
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
    native.observations.extend(checked.into_iter().map(|seen| {
        let fact = EngineFact::Yugabyte(seen.fact.into_fact());
        Observation::new(seen.source.to_owned(), seen.scope, ObservationBody::Engine(fact))
    }));
    Snapshot::from_parts(SnapshotBase::assemble(fields, Default::default())?, native).map(SnapshotAcquisition::from)
}

fn split_workload(workload: Option<YugabyteWorkload>) -> Result<(Option<Workload>, WorkloadNative)> {
    adapter_capture::split_workload(workload, bind_plan, |(costs, plans, waits), native| {
        let costs = costs.map(|storage| {
            native.costs = Some(NativeQueryCosts::from(storage));
            Default::default()
        });
        (costs, plans, waits)
    })
}

#[cfg(test)]
mod tests;
