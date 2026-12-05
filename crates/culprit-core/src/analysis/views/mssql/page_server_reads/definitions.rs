//! Optional SQL explains this historical query incarnation, never an operator or current owner.
use super::*;
use crate::analysis::views::query_store_definitions::{QueryStoreDefinitionBinding, StatementEvidence};
use crate::query_store_statement_report::*;

pub(super) fn statement(binding: QueryStoreDefinitionBinding<'_>) -> Box<QueryStoreStatementExplanation> {
    let qualification = match &binding {
        QueryStoreDefinitionBinding::Captured(_) => t!("view.page_server_reads.statement.captured"),
        QueryStoreDefinitionBinding::Matched(_) => t!("view.page_server_reads.statement.matched"),
        QueryStoreDefinitionBinding::NotObserved => t!("view.page_server_reads.statement.not_observed"),
        QueryStoreDefinitionBinding::SourceUnverified => t!("view.page_server_reads.statement.unverified"),
        QueryStoreDefinitionBinding::SourceChanged => t!("view.page_server_reads.statement.changed"),
        QueryStoreDefinitionBinding::IdentityUnavailable => t!("view.page_server_reads.statement.identity_unavailable"),
    };
    let state = binding.state();
    let missing =
        crate::telemetry::DefinitionPayload::Unavailable { reason: crate::telemetry::PayloadUnavailable::NotCollected };
    let evidence = match binding {
        QueryStoreDefinitionBinding::Captured(row) | QueryStoreDefinitionBinding::Matched(row) => StatementEvidence {
            binding: state,
            payload: &row.definition.sql,
            origin: row.definition.origin,
            monitoring_template_id: row.definition.monitoring_template_id.clone(),
            definition: Some(row.reference.clone()),
        },
        _ => StatementEvidence {
            binding: state,
            payload: &missing,
            origin: crate::telemetry::StatementOrigin::Unknown,
            monitoring_template_id: None,
            definition: None,
        },
    };
    let origin = match evidence.origin {
        crate::telemetry::StatementOrigin::Application => {
            t!("view.page_server_reads.statement.origin.application")
        }
        crate::telemetry::StatementOrigin::Culprit | crate::telemetry::StatementOrigin::CulpritMonitoring => {
            t!("view.page_server_reads.statement.origin.culprit")
        }
        crate::telemetry::StatementOrigin::EngineInternal => {
            t!("view.page_server_reads.statement.origin.internal")
        }
        crate::telemetry::StatementOrigin::Unknown => t!("view.page_server_reads.statement.origin.unknown"),
    };
    Box::new(evidence.explanation(format!("{qualification} {origin}")))
}

pub(super) fn append_limitations(read: &QueryStoreDefinitionRead, same_capture: bool, limitations: &mut Vec<String>) {
    limitations.push(t!("view.page_server_reads.statement.limit.selection"));
    if same_capture {
        limitations.push(t!("view.page_server_reads.statement.limit.captured"));
    } else {
        limitations.push(t!("view.page_server_reads.statement.limit.continuity"));
        match read.namespace {
            QueryStoreDefinitionNamespace::Matched => (),
            QueryStoreDefinitionNamespace::Unverified => {
                limitations.push(t!("view.page_server_reads.statement.unverified"))
            }
            QueryStoreDefinitionNamespace::Changed => limitations.push(t!("view.page_server_reads.statement.changed")),
        }
    }
    if !read.read_complete {
        limitations.push(if same_capture {
            t!("view.page_server_reads.statement.limit.captured_partial")
        } else {
            t!("view.page_server_reads.statement.limit.partial")
        });
    }
}
