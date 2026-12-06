use super::*;
use culprit_model::{SensitiveKind, StampLookup};

impl ClickHouseObservation {
    /// Keep measurements and logical database/table names. Hide physical nodes and caller-controlled identifiers
    /// in a shared report while preserving equality across its evidence.
    pub fn redact_for_sharing(&mut self, lookup: &StampLookup<'_>) {
        fn mask(value: &mut String, kind: SensitiveKind, lookup: &StampLookup<'_>) {
            if !value.is_empty() {
                *value = lookup.mask(kind, value);
            }
        }
        let node = match self {
            Self::WorkerPoolWindow(row) => &mut row.node,
            Self::NodePressure(row) => &mut row.node,
            Self::NodeMinute(row) => &mut row.node,
            Self::ActivityMinute(row) => &mut row.node,
            Self::PartsMinute(row) => &mut row.node,
            Self::DiskSpace(row) => {
                mask(&mut row.disk, SensitiveKind::DiskName, lookup);
                &mut row.node
            }
            Self::ExecutionPressure(row) => {
                mask(&mut row.request.query_id, SensitiveKind::QueryId, lookup);
                &mut row.request.node
            }
            Self::DistributedRegression(row) => {
                mask(&mut row.example.0, SensitiveKind::QueryId, lookup);
                if let Some((id, ..)) = &mut row.earlier_example {
                    mask(id, SensitiveKind::QueryId, lookup);
                }
                &mut row.node
            }
            Self::QuerySample(row) => {
                mask(&mut row.query_id, SensitiveKind::QueryId, lookup);
                &mut row.node
            }
            Self::ViewEvent(row) => {
                mask(&mut row.initial_query_id, SensitiveKind::QueryId, lookup);
                &mut row.node
            }
            Self::WorkerExecution(row) => {
                mask(&mut row.query_id, SensitiveKind::QueryId, lookup);
                mask(&mut row.initial_query_id, SensitiveKind::QueryId, lookup);
                &mut row.node
            }
            Self::Failure(row) => {
                mask(&mut row.query_id, SensitiveKind::QueryId, lookup);
                mask(&mut row.initial_query_id, SensitiveKind::QueryId, lookup);
                &mut row.node
            }
            Self::Execution(row) => {
                row.endpoint = None;
                mask(&mut row.focus.query_id, SensitiveKind::QueryId, lookup);
                &mut row.focus.node
            }
            Self::PlanComparison(row) => {
                mask(&mut row.earlier.node, SensitiveKind::Node, lookup);
                mask(&mut row.earlier.query_id, SensitiveKind::QueryId, lookup);
                mask(&mut row.recent.query_id, SensitiveKind::QueryId, lookup);
                &mut row.recent.node
            }
            Self::PartRetention(row) => {
                mask(&mut row.part_name, SensitiveKind::PartName, lookup);
                &mut row.node
            }
            Self::PartEvent(row) => {
                mask(&mut row.part_name, SensitiveKind::PartName, lookup);
                mask(&mut row.partition_id, SensitiveKind::PartitionId, lookup);
                mask(&mut row.query_id, SensitiveKind::QueryId, lookup);
                &mut row.node
            }
            Self::QueryFamily(row) => {
                row.redact_statement();
                if let Some(resources) = &mut row.resources {
                    resources.redact_examples(lookup);
                }
                &mut row.node
            }
            Self::Parts(row) => {
                mask(&mut row.partition_id, SensitiveKind::PartitionId, lookup);
                &mut row.node
            }
            Self::Merge(row) => {
                mask(&mut row.partition_id, SensitiveKind::PartitionId, lookup);
                mask(&mut row.result_part_name, SensitiveKind::PartName, lookup);
                &mut row.node
            }
            Self::Mutation(row) => {
                mask(&mut row.mutation_id, SensitiveKind::MutationId, lookup);
                mask(&mut row.latest_failed_part, SensitiveKind::PartName, lookup);
                &mut row.node
            }
            Self::Replica(row) => {
                mask(&mut row.replica_name, SensitiveKind::Replica, lookup);
                &mut row.node
            }
            Self::ReplicationTask(row) => {
                mask(&mut row.replica_name, SensitiveKind::Replica, lookup);
                mask(&mut row.node_name, SensitiveKind::Node, lookup);
                &mut row.node
            }
            Self::DistributedQueue(row) => &mut row.node,
            Self::AsyncInsert(row) => {
                mask(&mut row.query_id, SensitiveKind::QueryId, lookup);
                if let Some(id) = &mut row.flush_query_id {
                    mask(id, SensitiveKind::QueryId, lookup);
                }
                &mut row.node
            }
        };
        mask(node, SensitiveKind::Node, lookup);
    }

    /// Visit every sensitive identity this observation carries so workspace ingress stamps the exact set.
    pub fn visit_sensitive(&self, visit: &mut dyn FnMut(SensitiveKind, &str)) {
        fn record(value: &str, kind: SensitiveKind, visit: &mut dyn FnMut(SensitiveKind, &str)) {
            if !value.is_empty() {
                visit(kind, value);
            }
        }
        let node = match self {
            Self::WorkerPoolWindow(row) => &row.node,
            Self::NodePressure(row) => &row.node,
            Self::NodeMinute(row) => &row.node,
            Self::ActivityMinute(row) => &row.node,
            Self::PartsMinute(row) => &row.node,
            Self::DiskSpace(row) => {
                record(&row.disk, SensitiveKind::DiskName, visit);
                &row.node
            }
            Self::ExecutionPressure(row) => {
                record(&row.request.query_id, SensitiveKind::QueryId, visit);
                &row.request.node
            }
            Self::DistributedRegression(row) => {
                record(&row.example.0, SensitiveKind::QueryId, visit);
                if let Some((id, ..)) = &row.earlier_example {
                    record(id, SensitiveKind::QueryId, visit);
                }
                &row.node
            }
            Self::QuerySample(row) => {
                record(&row.query_id, SensitiveKind::QueryId, visit);
                &row.node
            }
            Self::ViewEvent(row) => {
                record(&row.initial_query_id, SensitiveKind::QueryId, visit);
                &row.node
            }
            Self::WorkerExecution(row) => {
                record(&row.query_id, SensitiveKind::QueryId, visit);
                record(&row.initial_query_id, SensitiveKind::QueryId, visit);
                &row.node
            }
            Self::Failure(row) => {
                record(&row.query_id, SensitiveKind::QueryId, visit);
                record(&row.initial_query_id, SensitiveKind::QueryId, visit);
                &row.node
            }
            Self::Execution(row) => {
                record(&row.focus.query_id, SensitiveKind::QueryId, visit);
                &row.focus.node
            }
            Self::PlanComparison(row) => {
                record(&row.earlier.node, SensitiveKind::Node, visit);
                record(&row.earlier.query_id, SensitiveKind::QueryId, visit);
                record(&row.recent.query_id, SensitiveKind::QueryId, visit);
                &row.recent.node
            }
            Self::PartRetention(row) => {
                record(&row.part_name, SensitiveKind::PartName, visit);
                &row.node
            }
            Self::PartEvent(row) => {
                record(&row.part_name, SensitiveKind::PartName, visit);
                record(&row.partition_id, SensitiveKind::PartitionId, visit);
                record(&row.query_id, SensitiveKind::QueryId, visit);
                &row.node
            }
            Self::QueryFamily(row) => {
                if let Some(resources) = &row.resources {
                    resources.visit_sensitive(visit);
                }
                &row.node
            }
            Self::Parts(row) => {
                record(&row.partition_id, SensitiveKind::PartitionId, visit);
                &row.node
            }
            Self::Merge(row) => {
                record(&row.partition_id, SensitiveKind::PartitionId, visit);
                record(&row.result_part_name, SensitiveKind::PartName, visit);
                &row.node
            }
            Self::Mutation(row) => {
                record(&row.mutation_id, SensitiveKind::MutationId, visit);
                record(&row.latest_failed_part, SensitiveKind::PartName, visit);
                &row.node
            }
            Self::Replica(row) => {
                record(&row.replica_name, SensitiveKind::Replica, visit);
                &row.node
            }
            Self::ReplicationTask(row) => {
                record(&row.replica_name, SensitiveKind::Replica, visit);
                record(&row.node_name, SensitiveKind::Node, visit);
                &row.node
            }
            Self::DistributedQueue(row) => &row.node,
            Self::AsyncInsert(row) => {
                record(&row.query_id, SensitiveKind::QueryId, visit);
                if let Some(id) = &row.flush_query_id {
                    record(id, SensitiveKind::QueryId, visit);
                }
                &row.node
            }
        };
        record(node, SensitiveKind::Node, visit);
    }
}
