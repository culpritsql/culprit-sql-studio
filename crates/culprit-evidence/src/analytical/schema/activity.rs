//! Native session/request observations keep blocker relationships in the same authenticated row.
use super::*;

mod point;

columns! {
    Activity {
        activity_facts => "ActivityFacts": required JsonContainer,
        blocking_status => "BlockingStatus": required String,
        waiting_on_lock => "WaitingOnLock": optional Bool,
        session_id => "SessionId": required String,
        session_generation => "SessionGeneration": required String,
        request_id => "RequestId": optional String,
        request_generation => "RequestGeneration": optional String,
        transaction_id => "TransactionId": optional String,
        idle => "Idle": required Bool,
        scope_basis => "ScopeBasis": required String,
        native_state => "NativeState": required String,
        native_database => "NativeDatabase": optional String,
        command => "Command": optional String,
        last_request_age_ms => "LastRequestAgeMs": optional ExactCounter,
        open_transactions => "OpenTransactions": optional Long,
        elapsed_ms => "ElapsedMs": optional ExactCounter,
        transaction_age_ms => "TransactionAgeMs": optional ExactCounter,
        session_cpu_ms => "SessionCpuMs": optional ExactCounter,
        session_logical_reads => "SessionLogicalReads": optional ExactCounter,
        session_physical_reads => "SessionPhysicalReads": optional ExactCounter,
        session_writes => "SessionWrites": optional ExactCounter,
        request_cpu_ms => "RequestCpuMs": optional ExactCounter,
        request_logical_reads => "RequestLogicalReads": optional ExactCounter,
        request_physical_reads => "RequestPhysicalReads": optional ExactCounter,
        request_writes => "RequestWrites": optional ExactCounter,
        wait_type => "WaitType": optional String,
        wait_elapsed_ms => "WaitElapsedMs": optional ExactCounter,
        wait_resources => "WaitResources": optional JsonContainer,
        wait_owners => "WaitOwners": optional JsonContainer,
        query_hash => "QueryHash": optional String,
        statement_identity => "StatementIdentity": optional JsonContainer,
        client_application => "ClientApplication": optional String,
        client_user => "ClientUser": optional String,
        client_host => "ClientHost": optional String,
    }
}

pub fn observations(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritActivityV1", common.iter().chain(Activity::FIELDS).copied())
}
