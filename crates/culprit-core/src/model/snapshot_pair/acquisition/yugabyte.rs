//! Compose position-bound DocDB facts and the separately owned workload plans.
use culprit_model::SnapshotBase;
use culprit_yugabyte_knowledge::scan::{IndexPopulation, ScanFacts, YugabyteAcquisition};

use super::{Acquisition, SnapshotAcquisition, require_source_ownership};
use crate::model::{scan_request::RecordedScanRequest, snapshot_pair::workload_rows};
use crate::{
    IndexNative, Observation, ObservationBody, Result, Snapshot, SnapshotNative, SnapshotOptions, TableNative,
    Workload, engine_ids,
    facts::{EngineFact, YugabyteFact},
    operations::IndexUsageScope,
};

impl SnapshotAcquisition {
    pub fn from_yugabyte(
        input: YugabyteAcquisition,
        workload: Option<Workload>,
        options: &SnapshotOptions,
    ) -> Result<Self> {
        options.require_default_workload_population()?;
        let scan_request = RecordedScanRequest::from_options(Some(options)).scan_request;
        Ok(Self(Acquisition::Yugabyte(Box::new(YugabytePending { input, workload, scan_request }))))
    }
}

pub(super) struct YugabytePending {
    input: YugabyteAcquisition,
    workload: Option<Workload>,
    scan_request: Option<culprit_model::resources::ScanRequestSummary>,
}

impl YugabytePending {
    pub(super) fn base(&self) -> &SnapshotBase {
        self.input.base()
    }

    pub(super) fn compose(self) -> Result<Snapshot> {
        let Self { input, workload, scan_request } = self;
        let (base, facts) = input.into_parts();
        let mut fields = base.into_fields();
        let mut native = SnapshotNative::empty(engine_ids::YUGABYTE);
        let (workload, workload_native) = workload_rows::split(workload)?;
        fields.workload = workload;
        fields.scan_request = scan_request;
        native.workload = workload_native;
        native.pressure = fields.pressure.as_ref().map(|_| Default::default());
        let ScanFacts { storage, index_population, node_resources, activity, terminations } = facts;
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
            native
                .observations
                .push(Observation::database(crate::source_id::INDEXES, ObservationBody::IndexUsageScope(scope)));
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
