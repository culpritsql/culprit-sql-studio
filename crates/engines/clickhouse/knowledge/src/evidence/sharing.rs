use super::*;
use culprit_model::{hide_secrets, redact::HiddenValues};

impl ClickHouseObservation {
    /// Keep measurements and schema objects. Shared table references must agree with the
    /// corresponding database field so a join uses the same owner before and after projection.
    pub fn redact_for_sharing(&mut self, hidden: &mut HiddenValues) -> Result<()> {
        // A placeholder cannot turn a malformed original into admissible evidence.
        if !self.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        hidden.try_share(|hidden| {
            self.project_fields(hidden);
            self.is_valid().then_some(()).ok_or_else(|| CollectionStop::InvalidPage.error())
        })
    }

    fn project_fields(&mut self, hidden: &mut HiddenValues) {
        // A partition can be a customer's number, and the names of its parts begin with it.
        let mut hide = |what, value: &mut String| {
            if !value.is_empty() {
                *value = hidden.label(what, value);
            }
        };
        let (node, database) = match self {
            Self::WorkerPoolWindow(row) => return hide_secrets([&mut row.node]),
            Self::NodePressure(row) => (&mut row.node, &mut row.database),
            Self::NodeStatement(row) | Self::RunningStatement(row) => {
                row.redact_statement();
                row.client.hide_secrets();
                (&mut row.node, &mut row.database)
            }
            Self::NodeMinute(row) => (&mut row.node, &mut row.database),
            Self::ActivityMinute(row) => (&mut row.node, &mut row.database),
            Self::PartsMinute(row) => (&mut row.node, &mut row.database),
            Self::DiskSpace(row) => {
                hide_secrets([&mut row.disk]);
                (&mut row.node, &mut row.database)
            }
            Self::ExecutionPressure(row) => return row.request.redact_for_sharing(),
            Self::SendingStop(row) => {
                row.redact_statement();
                row.client.hide_secrets();
                hide_secrets(row.query_id.as_mut());
                (&mut row.node, &mut row.database)
            }
            Self::DistributedRegression(row) => {
                hide_secrets([&mut row.example.0]);
                if let Some((id, ..)) = &mut row.earlier_example {
                    hide_secrets([id]);
                }
                (&mut row.node, &mut row.database)
            }
            Self::QuerySample(row) => {
                hide_secrets([&mut row.query_id]);
                (&mut row.node, &mut row.database)
            }
            Self::ViewEvent(row) => {
                project_relation(&mut row.view_name, &row.database);
                project_relation(&mut row.view_target, &row.database);
                hide_secrets([&mut row.initial_query_id]);
                (&mut row.node, &mut row.database)
            }
            Self::WorkerExecution(row) => {
                hide_secrets([&mut row.query_id]);
                hide_secrets([&mut row.initial_query_id]);
                (&mut row.node, &mut row.database)
            }
            Self::Failure(row) => {
                for table in &mut row.tables {
                    project_relation(table, &row.database);
                }
                // An unknown exception maps to the catch-all incident. Cancellation is a
                // recognized, non-incident outcome and must remain so after replay.
                if ClickHouseIncident::from_exception_name(&row.exception_name)
                    == Some(ClickHouseIncident::RejectedQuery)
                {
                    row.exception_name = culprit_model::REDACTED_PLACEHOLDER.into();
                }
                hide_secrets([&mut row.query_id]);
                hide_secrets([&mut row.initial_query_id]);
                (&mut row.node, &mut row.database)
            }
            Self::Execution(row) => return row.redact_for_sharing(),
            Self::PlanComparison(row) => {
                row.earlier.redact_for_sharing();
                return row.recent.redact_for_sharing();
            }
            Self::PartRetention(row) => {
                hide_secrets([&mut row.removal_state]);
                hide("part", &mut row.part_name);
                (&mut row.node, &mut row.database)
            }
            Self::PartEvent(row) => {
                hide_secrets([&mut row.event]);
                hide("part", &mut row.part_name);
                hide("partition", &mut row.partition_id);
                hide_secrets([&mut row.query_id]);
                (&mut row.node, &mut row.database)
            }
            Self::QueryFamily(row) => {
                row.redact_statement();
                if let Some(resources) = &mut row.resources {
                    resources.redact_examples();
                }
                (&mut row.node, &mut row.database)
            }
            Self::Parts(row) => {
                hide("partition", &mut row.partition_id);
                (&mut row.node, &mut row.database)
            }
            Self::PartLimit(row) => {
                hide("partition", &mut row.partition_id);
                (&mut row.node, &mut row.database)
            }
            Self::Merge(row) => {
                hide("partition", &mut row.partition_id);
                hide("part", &mut row.result_part_name);
                (&mut row.node, &mut row.database)
            }
            Self::Mutation(row) => {
                hide_secrets([&mut row.mutation_id]);
                hide("part", &mut row.latest_failed_part);
                (&mut row.node, &mut row.database)
            }
            Self::Replica(row) => {
                hide_secrets([&mut row.replica_name]);
                (&mut row.node, &mut row.database)
            }
            Self::ReplicationTask(row) => {
                row.task_type = culprit_model::REDACTED_PLACEHOLDER.into();
                hide_secrets([&mut row.replica_name].into_iter().chain(&mut row.source_replica));
                hide_secrets([&mut row.node_name]);
                (&mut row.node, &mut row.database)
            }
            Self::DistributedQueue(row) => (&mut row.node, &mut row.database),
            Self::AsyncInsert(row) => {
                hide_secrets([&mut row.status]);
                hide_secrets([&mut row.query_id]);
                if let Some(id) = &mut row.flush_query_id {
                    hide_secrets([id]);
                }
                (&mut row.node, &mut row.database)
            }
        };
        hide_secrets([node, database]);
    }
}

impl ClickHouseExecution {
    pub(super) fn redact_for_sharing(&mut self) {
        for table in &mut self.tables {
            project_relation(table, &self.focus.database);
        }
        if let Some(client) = &mut self.client {
            client.hide_secrets();
        }
        self.redact_statement();
        self.focus.redact_for_sharing();
    }

    pub(super) fn redact_statement(&mut self) {
        if let Some(statement) = &mut self.statement {
            statement.redact_for_grammar(culprit_clickhouse_portable::PROFILE.grammar);
        }
    }
}

impl ClickHouseRequestIdentity {
    pub(super) fn redact_for_sharing(&mut self) {
        hide_secrets([&mut self.node, &mut self.database, &mut self.query_id]);
    }
}

/// A captured reference can name a different database. Use the grammar to withhold unverified qualifiers.
fn project_relation(name: &mut String, database: &str) {
    if name.is_empty() {
        return;
    }
    let grammar = culprit_clickhouse_portable::PROFILE.grammar;
    let project = |name: &str| {
        culprit_model::sql::redact_identifier_chain_for_grammar(name, grammar).unwrap_or_else(|| "…".into())
    };
    *name = match name.strip_prefix(database).and_then(|suffix| suffix.strip_prefix('.')) {
        Some(leaf) => {
            let owner = culprit_model::without_secrets(database);
            let leaf = if leaf.contains('.') { "…".into() } else { project(leaf) };
            format!("{owner}.{leaf}")
        }
        None => project(name),
    };
}
