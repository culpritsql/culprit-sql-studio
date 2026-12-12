use super::*;
use culprit_model::{SensitiveKind, StampLookup};

impl ClickHouseObservation {
    /// Keep measurements and schema objects. Shared table references must agree with the
    /// corresponding database field so a join uses the same owner before and after projection.
    pub fn redact_for_sharing(&mut self, lookup: &StampLookup<'_>) -> Result<()> {
        // A placeholder cannot turn a malformed original into admissible evidence.
        if !self.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        self.project_fields(lookup);
        self.is_valid().then_some(()).ok_or_else(|| CollectionStop::InvalidPage.error())
    }

    fn project_fields(&mut self, lookup: &StampLookup<'_>) {
        fn mask(value: &mut String, kind: SensitiveKind, lookup: &StampLookup<'_>) {
            if !value.is_empty() {
                *value = lookup.mask(kind, value);
            }
        }
        let (node, database) = match self {
            Self::WorkerPoolWindow(row) => return mask(&mut row.node, SensitiveKind::Node, lookup),
            Self::NodePressure(row) => (&mut row.node, &mut row.database),
            Self::NodeMinute(row) => (&mut row.node, &mut row.database),
            Self::ActivityMinute(row) => (&mut row.node, &mut row.database),
            Self::PartsMinute(row) => (&mut row.node, &mut row.database),
            Self::DiskSpace(row) => {
                mask(&mut row.disk, SensitiveKind::DiskName, lookup);
                (&mut row.node, &mut row.database)
            }
            Self::ExecutionPressure(row) => return row.request.redact_for_sharing(lookup),
            Self::DistributedRegression(row) => {
                mask(&mut row.example.0, SensitiveKind::QueryId, lookup);
                if let Some((id, ..)) = &mut row.earlier_example {
                    mask(id, SensitiveKind::QueryId, lookup);
                }
                (&mut row.node, &mut row.database)
            }
            Self::QuerySample(row) => {
                mask(&mut row.query_id, SensitiveKind::QueryId, lookup);
                (&mut row.node, &mut row.database)
            }
            Self::ViewEvent(row) => {
                project_relation(&mut row.view_name, &row.database, lookup);
                project_relation(&mut row.view_target, &row.database, lookup);
                mask(&mut row.initial_query_id, SensitiveKind::QueryId, lookup);
                (&mut row.node, &mut row.database)
            }
            Self::WorkerExecution(row) => {
                mask(&mut row.query_id, SensitiveKind::QueryId, lookup);
                mask(&mut row.initial_query_id, SensitiveKind::QueryId, lookup);
                (&mut row.node, &mut row.database)
            }
            Self::Failure(row) => {
                for table in &mut row.tables {
                    project_relation(table, &row.database, lookup);
                }
                // An unknown exception maps to the catch-all incident. Cancellation is a
                // recognized, non-incident outcome and must remain so after replay.
                if ClickHouseIncident::from_exception_name(&row.exception_name)
                    == Some(ClickHouseIncident::RejectedQuery)
                {
                    row.exception_name = culprit_model::REDACTED_PLACEHOLDER.into();
                }
                mask(&mut row.query_id, SensitiveKind::QueryId, lookup);
                mask(&mut row.initial_query_id, SensitiveKind::QueryId, lookup);
                (&mut row.node, &mut row.database)
            }
            Self::Execution(row) => return row.redact_for_sharing(lookup),
            Self::PlanComparison(row) => {
                row.earlier.redact_for_sharing(lookup);
                return row.recent.redact_for_sharing(lookup);
            }
            Self::PartRetention(row) => {
                mask(&mut row.removal_state, SensitiveKind::NativeState, lookup);
                mask(&mut row.part_name, SensitiveKind::PartName, lookup);
                (&mut row.node, &mut row.database)
            }
            Self::PartEvent(row) => {
                if !row.known_event() {
                    mask(&mut row.event, SensitiveKind::NativeState, lookup);
                }
                mask(&mut row.part_name, SensitiveKind::PartName, lookup);
                mask(&mut row.partition_id, SensitiveKind::PartitionId, lookup);
                mask(&mut row.query_id, SensitiveKind::QueryId, lookup);
                (&mut row.node, &mut row.database)
            }
            Self::QueryFamily(row) => {
                row.redact_statement();
                if let Some(resources) = &mut row.resources {
                    resources.redact_examples(lookup);
                }
                (&mut row.node, &mut row.database)
            }
            Self::Parts(row) => {
                mask(&mut row.partition_id, SensitiveKind::PartitionId, lookup);
                (&mut row.node, &mut row.database)
            }
            Self::Merge(row) => {
                mask(&mut row.partition_id, SensitiveKind::PartitionId, lookup);
                mask(&mut row.result_part_name, SensitiveKind::PartName, lookup);
                (&mut row.node, &mut row.database)
            }
            Self::Mutation(row) => {
                mask(&mut row.mutation_id, SensitiveKind::MutationId, lookup);
                mask(&mut row.latest_failed_part, SensitiveKind::PartName, lookup);
                (&mut row.node, &mut row.database)
            }
            Self::Replica(row) => {
                mask(&mut row.replica_name, SensitiveKind::Replica, lookup);
                (&mut row.node, &mut row.database)
            }
            Self::ReplicationTask(row) => {
                row.task_type = culprit_model::REDACTED_PLACEHOLDER.into();
                mask(&mut row.replica_name, SensitiveKind::Replica, lookup);
                mask(&mut row.node_name, SensitiveKind::Node, lookup);
                (&mut row.node, &mut row.database)
            }
            Self::DistributedQueue(row) => (&mut row.node, &mut row.database),
            Self::AsyncInsert(row) => {
                if row.outcome().is_none() {
                    mask(&mut row.status, SensitiveKind::NativeState, lookup);
                }
                mask(&mut row.query_id, SensitiveKind::QueryId, lookup);
                if let Some(id) = &mut row.flush_query_id {
                    mask(id, SensitiveKind::QueryId, lookup);
                }
                (&mut row.node, &mut row.database)
            }
        };
        mask(node, SensitiveKind::Node, lookup);
        mask(database, SensitiveKind::DatabaseName, lookup);
    }

    /// Visit every sensitive identity this observation carries so workspace ingress stamps the exact set.
    pub fn visit_sensitive(&self, visit: &mut dyn FnMut(SensitiveKind, &str)) {
        fn record(value: &str, kind: SensitiveKind, visit: &mut dyn FnMut(SensitiveKind, &str)) {
            if !value.is_empty() {
                visit(kind, value);
            }
        }
        let (node, database) = match self {
            Self::WorkerPoolWindow(row) => return record(&row.node, SensitiveKind::Node, visit),
            Self::NodePressure(row) => (&row.node, &row.database),
            Self::NodeMinute(row) => (&row.node, &row.database),
            Self::ActivityMinute(row) => (&row.node, &row.database),
            Self::PartsMinute(row) => (&row.node, &row.database),
            Self::DiskSpace(row) => {
                record(&row.disk, SensitiveKind::DiskName, visit);
                (&row.node, &row.database)
            }
            Self::ExecutionPressure(row) => return row.request.visit_sensitive(visit),
            Self::DistributedRegression(row) => {
                record(&row.example.0, SensitiveKind::QueryId, visit);
                if let Some((id, ..)) = &row.earlier_example {
                    record(id, SensitiveKind::QueryId, visit);
                }
                (&row.node, &row.database)
            }
            Self::QuerySample(row) => {
                record(&row.query_id, SensitiveKind::QueryId, visit);
                (&row.node, &row.database)
            }
            Self::ViewEvent(row) => {
                record(&row.initial_query_id, SensitiveKind::QueryId, visit);
                (&row.node, &row.database)
            }
            Self::WorkerExecution(row) => {
                record(&row.query_id, SensitiveKind::QueryId, visit);
                record(&row.initial_query_id, SensitiveKind::QueryId, visit);
                (&row.node, &row.database)
            }
            Self::Failure(row) => {
                record(&row.query_id, SensitiveKind::QueryId, visit);
                record(&row.initial_query_id, SensitiveKind::QueryId, visit);
                (&row.node, &row.database)
            }
            Self::Execution(row) => return row.focus.visit_sensitive(visit),
            Self::PlanComparison(row) => {
                row.earlier.visit_sensitive(visit);
                return row.recent.visit_sensitive(visit);
            }
            Self::PartRetention(row) => {
                record(&row.removal_state, SensitiveKind::NativeState, visit);
                record(&row.part_name, SensitiveKind::PartName, visit);
                (&row.node, &row.database)
            }
            Self::PartEvent(row) => {
                if !row.known_event() {
                    record(&row.event, SensitiveKind::NativeState, visit);
                }
                record(&row.part_name, SensitiveKind::PartName, visit);
                record(&row.partition_id, SensitiveKind::PartitionId, visit);
                record(&row.query_id, SensitiveKind::QueryId, visit);
                (&row.node, &row.database)
            }
            Self::QueryFamily(row) => {
                if let Some(resources) = &row.resources {
                    resources.visit_sensitive(visit);
                }
                (&row.node, &row.database)
            }
            Self::Parts(row) => {
                record(&row.partition_id, SensitiveKind::PartitionId, visit);
                (&row.node, &row.database)
            }
            Self::Merge(row) => {
                record(&row.partition_id, SensitiveKind::PartitionId, visit);
                record(&row.result_part_name, SensitiveKind::PartName, visit);
                (&row.node, &row.database)
            }
            Self::Mutation(row) => {
                record(&row.mutation_id, SensitiveKind::MutationId, visit);
                record(&row.latest_failed_part, SensitiveKind::PartName, visit);
                (&row.node, &row.database)
            }
            Self::Replica(row) => {
                record(&row.replica_name, SensitiveKind::Replica, visit);
                (&row.node, &row.database)
            }
            Self::ReplicationTask(row) => {
                record(&row.replica_name, SensitiveKind::Replica, visit);
                record(&row.node_name, SensitiveKind::Node, visit);
                (&row.node, &row.database)
            }
            Self::DistributedQueue(row) => (&row.node, &row.database),
            Self::AsyncInsert(row) => {
                if row.outcome().is_none() {
                    record(&row.status, SensitiveKind::NativeState, visit);
                }
                record(&row.query_id, SensitiveKind::QueryId, visit);
                if let Some(id) = &row.flush_query_id {
                    record(id, SensitiveKind::QueryId, visit);
                }
                (&row.node, &row.database)
            }
        };
        record(node, SensitiveKind::Node, visit);
        record(database, SensitiveKind::DatabaseName, visit);
    }
}

impl ClickHousePartEvent {
    /// These are the two operations named by the part-flow read. Other native
    /// strings still participate in identity joins through NativeState tokens.
    fn known_event(&self) -> bool {
        matches!(self.event.as_str(), "NewPart" | "MergeParts")
    }
}

impl ClickHouseExecution {
    pub(super) fn redact_for_sharing(&mut self, lookup: &StampLookup<'_>) {
        self.endpoint = None;
        for table in &mut self.tables {
            project_relation(table, &self.focus.database, lookup);
        }
        self.focus.redact_for_sharing(lookup);
    }
}

impl ClickHouseRequestIdentity {
    pub(super) fn redact_for_sharing(&mut self, lookup: &StampLookup<'_>) {
        self.node = lookup.mask(SensitiveKind::Node, &self.node);
        self.database = lookup.mask(SensitiveKind::DatabaseName, &self.database);
        self.query_id = lookup.mask(SensitiveKind::QueryId, &self.query_id);
    }

    pub(super) fn visit_sensitive(&self, visit: &mut dyn FnMut(SensitiveKind, &str)) {
        visit(SensitiveKind::Node, &self.node);
        visit(SensitiveKind::DatabaseName, &self.database);
        visit(SensitiveKind::QueryId, &self.query_id);
    }
}

/// A captured reference can name a different database. Use the grammar to withhold
/// unverified qualifiers, and only bind a matching owner to its existing token.
fn project_relation(name: &mut String, database: &str, lookup: &StampLookup<'_>) {
    if name.is_empty() {
        return;
    }
    let grammar = culprit_clickhouse_portable::PROFILE.grammar;
    let project = |name: &str| {
        culprit_model::sql::redact_identifier_chain_for_grammar(name, grammar).unwrap_or_else(|| "…".into())
    };
    *name = match name.strip_prefix(database).and_then(|suffix| suffix.strip_prefix('.')) {
        Some(leaf) => {
            let owner = lookup.mask(SensitiveKind::DatabaseName, database);
            let leaf = if leaf.contains('.') { "…".into() } else { project(leaf) };
            format!("{owner}.{leaf}")
        }
        None => project(name),
    };
}
