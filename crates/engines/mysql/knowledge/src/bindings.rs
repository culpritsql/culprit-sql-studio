//! Publish the declarations this engine owns. Referenced types have their own writers.
//!
//! A row of the table of reads needs no line here. The table exports it with the types that it's made of.

#[ts_rs::writer]
#[test]
fn export_engine_declarations() {
    use crate::galera::{ClusterHealth, GroupMember, MariadbGaleraMetadata, MariadbGaleraPoint, RecentPause};
    use crate::group_replication::{
        MysqlGroupMember, MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint, MysqlGroupStatistics,
    };
    use crate::innodb_purge::{InnodbPurgeBacklog, InnodbPurgeReading};
    use crate::innodb_waits::{InnodbWait, InnodbWaitInterval, InnodbWaitReading};
    use crate::jobs::{
        MysqlEventCatalogLayout, MysqlEventSchedulerSetting, MysqlEventStatus, MysqlEventType, MysqlScheduledEvent,
    };
    use crate::native_failures::error_log::MysqlErrorLogObservation;
    use crate::session_memory::{SessionMemoryContext, SessionMemoryObservation, SessionMemorySnapshot};
    use ts_rs::{Config, TS};

    let Some(directory) = std::env::var_os("CULPRIT_MYSQL_KNOWLEDGE_EXPORT_DIR") else { return };
    let config = Config::from_env().with_out_dir(&directory);
    export_rows_of_reads(&config, directory.as_ref());
    crate::own_reports::MysqlReport::export(&config).unwrap();
    crate::own_reports::MysqlReportKind::export(&config).unwrap();
    crate::catalog::IndexPart::export(&config).unwrap();
    crate::incidents::MysqlChannelFailure::export(&config).unwrap();
    crate::diagnostic_incident::MysqlDiagnosticIncident::export(&config).unwrap();
    crate::incidents::MysqlIncidentFamily::export(&config).unwrap();
    crate::incidents::MysqlVerdict::export(&config).unwrap();
    crate::own_conditions::MysqlOriginalCondition::export(&config).unwrap();
    crate::request_work::MysqlCurrentRequestWorkObservation::export(&config).unwrap();
    crate::replication_trends::MysqlReplicationGauge::export(&config).unwrap();
    crate::request_work::MysqlCurrentRequestWork::export(&config).unwrap();
    crate::request_work::MysqlStageEvent::export(&config).unwrap();
    crate::request_work::MysqlStageObservation::export(&config).unwrap();
    crate::request_work::MysqlStageUnavailable::export(&config).unwrap();
    crate::metadata_locks::MetadataLockContextDescription::<()>::export(&config).unwrap();
    crate::metadata_locks::queue::MetadataQueueCandidate::export(&config).unwrap();
    crate::metadata_locks::MysqlMetadataLockAvailability::export(&config).unwrap();
    crate::metadata_locks::MysqlMetadataLockOrigin::export(&config).unwrap();
    crate::metadata_locks::MysqlMetadataLockPoint::export(&config).unwrap();
    crate::metadata_locks::MysqlMetadataLockResource::export(&config).unwrap();
    crate::metadata_locks::MysqlMetadataLockTicket::export(&config).unwrap();
    crate::metadata_locks::MysqlMetadataTransactionEvent::export(&config).unwrap();
    crate::session_context::MysqlSessionContext::export(&config).unwrap();
    crate::settings::MysqlSettingsFormat::export(&config).unwrap();
    crate::admission_history::MysqlStatusReading::export(&config).unwrap();
    crate::admission_history::MysqlConnectionRefusalInterval::export(&config).unwrap();
    crate::connection_clients::ApplicationNames::export(&config).unwrap();
    crate::connection_clients::ConnectionClient::export(&config).unwrap();
    crate::connection_clients::ConnectionClients::export(&config).unwrap();
    crate::connection_clients::ConnectionsInUse::export(&config).unwrap();
    crate::connection_clients::MostConnections::export(&config).unwrap();
    crate::innodb_transactions::read_views::PurgeHolder::export(&config).unwrap();
    crate::thread_pool::sessions::GroupSession::export(&config).unwrap();
    crate::thread_pool::sessions::GroupSessions::export(&config).unwrap();
    crate::thread_pool::sessions::ThreadGroupSession::export(&config).unwrap();
    crate::innodb_transactions::read_views::ReadViewHolder::export(&config).unwrap();
    crate::digest_history::MysqlDigestReading::export(&config).unwrap();
    crate::digest_history::MysqlDigestRegression::export(&config).unwrap();
    crate::source_question::MysqlQuestion::export(&config).unwrap();
    crate::source_question::MysqlPrerequisite::<()>::export(&config).unwrap();
    crate::source_question::MysqlAnswer::export(&config).unwrap();
    crate::source_question::MetadataLockContextAnswer::export(&config).unwrap();
    crate::capture_dataset::MysqlCaptureDataset::export(&config).unwrap();
    crate::member_history::ReplicationMemberCondition::export(&config).unwrap();
    crate::member_history::ReplicationMemberCounters::export(&config).unwrap();
    crate::member_history::ReplicationMemberIdentity::export(&config).unwrap();
    crate::member_history::ReplicationMemberInterval::export(&config).unwrap();
    crate::member_history::ReplicationMemberReading::export(&config).unwrap();
    crate::member_log::GroupMemberLog::export(&config).unwrap();
    crate::member_log::MemberLogAnswer::export(&config).unwrap();
    crate::member_log::MemberLogEntry::export(&config).unwrap();
    crate::member_log::MemberLogEvent::export(&config).unwrap();
    crate::conflict_losers::ConflictLoser::export(&config).unwrap();
    crate::conflict_losers::ConflictLosers::export(&config).unwrap();
    crate::conflict_losers::ConflictLosersAnswer::export(&config).unwrap();
    crate::conflict_losers::ConflictTrace::export(&config).unwrap();
    crate::replica_writers::ReplicaClientWrites::export(&config).unwrap();
    crate::replica_writers::ReplicaWriters::export(&config).unwrap();
    crate::replica_writers::ReplicaWritersAnswer::export(&config).unwrap();
    crate::member_loss::GroupListRead::export(&config).unwrap();
    crate::member_loss::GroupMemberLoss::export(&config).unwrap();
    crate::replication_reports::galera::GaleraOrigin::export(&config).unwrap();
    crate::replication_reports::galera::GaleraReport::export(&config).unwrap();
    crate::replication_reports::group_replication::GroupReplicationOrigin::export(&config).unwrap();
    crate::replication_reports::group_replication::GroupReplicationReport::export(&config).unwrap();
    MysqlGroupMember::export(&config).unwrap();
    crate::group_replication::GroupMemberName::export(&config).unwrap();
    MysqlGroupReplicationMetadata::export(&config).unwrap();
    MysqlGroupReplicationPoint::export(&config).unwrap();
    MysqlGroupStatistics::export(&config).unwrap();
    MysqlEventCatalogLayout::export(&config).unwrap();
    MysqlEventStatus::export(&config).unwrap();
    MysqlEventType::export(&config).unwrap();
    MysqlEventSchedulerSetting::export(&config).unwrap();
    crate::facts::MysqlFact::<(), (), ()>::export(&config).unwrap();
    crate::jobs::MysqlEventsMetadata::export(&config).unwrap();
    MysqlScheduledEvent::export(&config).unwrap();
    crate::jobs::recorded::EventRunIdentity::export(&config).unwrap();
    crate::jobs::recorded::EventRunTime::export(&config).unwrap();
    crate::jobs::recorded::EventStartIdentity::export(&config).unwrap();
    crate::jobs::recorded::EventLocalTime::export(&config).unwrap();
    SessionMemoryContext::export(&config).unwrap();
    SessionMemoryObservation::export(&config).unwrap();
    SessionMemorySnapshot::export(&config).unwrap();
    MysqlErrorLogObservation::export(&config).unwrap();
    ClusterHealth::export(&config).unwrap();
    GroupMember::export(&config).unwrap();
    RecentPause::export(&config).unwrap();
    MariadbGaleraMetadata::export(&config).unwrap();
    MariadbGaleraPoint::export(&config).unwrap();
    InnodbPurgeBacklog::export(&config).unwrap();
    InnodbPurgeReading::export(&config).unwrap();
    InnodbWait::export(&config).unwrap();
    InnodbWaitInterval::export(&config).unwrap();
    InnodbWaitReading::export(&config).unwrap();
}

/// `dev/generated_bindings.py` reads their names from this file, so they stand in no list there.
#[ts_rs::writer]
fn export_rows_of_reads(config: &ts_rs::Config, directory: &std::path::Path) {
    use culprit_protocol::declared_reads::test_support::contracts::Export;
    use ts_rs::TypeVisitor;

    let mut export = Export::of(env!("CARGO_CRATE_NAME"), config);
    macro_rules! visit_rows {
        (
            point { $($dataset:ident = $read:ty => $fact:ident($row:ty);)* }
            common { $($common:ident = $common_read:ty => $common_fact:ident($common_row:ty);)* }
            server { $($server:ident = $server_read:ty => $server_fact:ident($server_row:ty);)* }
            own { $($own:ident = $own_read:ty => $($own_fact:ident($own_row:ty)),*;)* }
            shared { $($shared:ident = $shared_read:ty => $($shared_fact:ident($shared_row:ty)),*;)* }
            paged { $($paged:ty;)* }
        ) => {
            $(export.visit::<$row>();)*
            $(export.visit::<$common_row>();)*
            $(export.visit::<$server_row>();)*
            $($(export.visit::<$own_row>();)*)*
            $($(export.visit::<$shared_row>();)*)*
        };
    }
    crate::reads::every_read! { visit_rows }
    export.finish(directory);
}
