//! MySQL and MariaDB, told apart by the server's product where they differ.

use super::*;
use crate::model::Capability;
use crate::retained_synthesis::collected_evidence::catalogs;

mod connection_outcomes;
use culprit_mysql_portable as portable;
pub use culprit_mysql_portable::ID;
pub(super) use portable::{MARIADB_PRODUCT, PRIMARY_PRODUCT};

pub(super) struct Mysql;

/// One Performance Schema event belongs to a physical thread and its native timer generation.
pub fn activity_statement_identity(
    session: &crate::telemetry::NativeActivityIdentity,
    request: &crate::telemetry::NativeActivityIdentity,
) -> Option<crate::telemetry::NativeIdentity> {
    fn canonical(value: &str, nonzero: bool) -> bool {
        value.parse::<u64>().is_ok_and(|number| (!nonzero || number > 0) && number.to_string() == value)
    }
    if !canonical(&session.id, true)
        || !canonical(&session.generation, true)
        || !canonical(&request.id, true)
        || !canonical(&request.generation, false)
    {
        return None;
    }
    Some(
        crate::telemetry::NativeIdentity::new(crate::telemetry::digest(
            format!("{}|{}|{}|{}", session.id, session.generation, request.id, request.generation).as_bytes(),
        ))
        .qualified("source", "performance_schema.events_statements_current")
        .qualified("basis", "thread-event-start"),
    )
}

fn mysql_product(server: &ServerInfo) -> &'static ProductDescriptor {
    if server.engine != crate::engine_ids::MYSQL {
        return &PRIMARY_PRODUCT;
    }
    portable::PROFILE.product(&server.product).unwrap_or(&PRIMARY_PRODUCT)
}

fn index_visibility(server: &ServerInfo) -> IndexVisibility {
    mysql_product(server).index_visibility.unwrap_or(IndexVisibility::Invisible)
}

/// Performance Schema names encode their instrument class in the path. A lock protecting a redo
/// structure measures synchronization, even when its object name contains "redo".
fn wait_instrument(event: &str) -> Option<(crate::telemetry::WaitClass, &'static str)> {
    use crate::telemetry::WaitClass;
    let path = event.to_ascii_lowercase();
    let (class, category) = if path.starts_with("wait/synch/") {
        (WaitClass::Latch, "Latch")
    } else if path.starts_with("wait/lock/") {
        (WaitClass::Lock, "Lock")
    } else if path.starts_with("wait/io/file/innodb/innodb_log_file")
        || path.starts_with("wait/io/file/innodb/innodb_redo")
    {
        (WaitClass::Log, "Log")
    } else if path.starts_with("wait/io/file/") {
        (WaitClass::Io, "IO")
    } else if path.starts_with("wait/io/table/") {
        (WaitClass::Io, "Table IO")
    } else if path.starts_with("wait/io/socket/") {
        (WaitClass::Network, "Network")
    } else {
        return None;
    };
    Some((class, category))
}
pub fn wait_category(event: &str) -> &'static str {
    wait_instrument(event).map_or("Other", |(_, category)| category)
}

const EDITOR_CATALOG: EditorCatalogQueries = EditorCatalogQueries {
    columns: "/* culprit */ SELECT c.TABLE_SCHEMA, c.TABLE_NAME, t.TABLE_TYPE, c.COLUMN_NAME, c.COLUMN_TYPE
               FROM information_schema.COLUMNS c
               JOIN information_schema.TABLES t ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME
              WHERE c.TABLE_SCHEMA = DATABASE()
              ORDER BY c.TABLE_SCHEMA, c.TABLE_NAME, c.ORDINAL_POSITION",
    databases: "/* culprit */ SELECT SCHEMA_NAME FROM information_schema.SCHEMATA
              WHERE SCHEMA_NAME NOT IN ('mysql', 'sys', 'performance_schema', 'information_schema') ORDER BY SCHEMA_NAME",
    supplemental: None,
};

const ARCHIVE_PLACEHOLDERS: &[&str] = &{
    const SOURCES: &[crate::Source] = culprit_mysql_knowledge::reads::sources::ALL;
    const OWNED_COUNT: usize = SOURCES.len() - 1;
    let mut owned = [""; OWNED_COUNT];
    let mut next = 0;
    let mut index = 0;
    while index < SOURCES.len() {
        let name = SOURCES[index].name;
        // The framework supplies query logs. MySQL's Galera report carries independent coverage.
        if !same_source_name(name.as_bytes(), culprit_mysql_knowledge::reads::GALERA_SOURCE.as_bytes()) {
            owned[next] = name;
            next += 1;
        }
        index += 1;
    }
    assert!(next == OWNED_COUNT);
    crate::source_id::ordered_archive_sources::<{ OWNED_COUNT + crate::source_id::ARCHIVE_FRAMEWORK_SOURCES.len() }>(
        &owned,
    )
};

const fn same_source_name(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

impl NativeEngineSpec for Mysql {
    fn replication_channel(&self) -> Option<&'static culprit_check_kit::replication::ChannelTrend> {
        Some(&culprit_mysql_knowledge::replication::CHANNEL_TREND)
    }

    fn cleanup_check_words(&self) -> Option<culprit_check_kit::maintenance::CleanupWords> {
        Some(culprit_mysql_knowledge::checks::CLEANUP_CHECK_WORDS)
    }

    fn replica_lag_advice(&self) -> culprit_checks::replica_lag::NativeAdvice {
        culprit_checks::replica_lag::NativeAdvice {
            stopped: Some(culprit_mysql_knowledge::checks::stopped_replica_advice),
            ..Default::default()
        }
    }

    fn prepared_owner_checks<'a>(
        &self,
        source: crate::ResolvedSnapshot<'a>,
        base: &'a crate::SnapshotBase,
    ) -> crate::Result<Vec<Box<dyn culprit_check_kit::Check + 'a>>> {
        use crate::analysis::checks::mysql::{cluster_health, missing_histogram, row_lock_waits};
        Ok(vec![
            Box::new(cluster_health::bind(source, base)),
            Box::new(row_lock_waits::bind(source, base)),
            Box::new(missing_histogram::bind(source, base)),
        ])
    }

    fn retained_catalog(&self) -> Box<dyn catalogs::CatalogProjection> {
        Box::new(culprit_mysql_knowledge::catalog::TableEngines::default())
    }

    fn jobs_declaration(&self) -> Option<&'static culprit_check_kit::sections::JobsDecl> {
        Some(&culprit_mysql_knowledge::jobs::JOBS_SECTION)
    }

    fn configuration_check<'s>(
        &self,
        snapshot: &'s crate::SnapshotDraft,
        access: crate::EngineAccess,
        _plans: crate::CheckPlans<'_>,
    ) -> crate::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
        Ok(Some(Box::new(crate::analysis::checks::mysql::config::MysqlConfigDiagnosis::from_snapshot(
            snapshot, access,
        )?)))
    }

    fn record_profile(&self) -> Option<&'static super::Profile> {
        Some(&culprit_mysql_portable::PROFILE)
    }

    fn archive_placeholder_sources(&self) -> &'static [&'static str] {
        ARCHIVE_PLACEHOLDERS
    }
    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str] {
        use crate::telemetry::MYSQL_SCHEDULED_EVENTS_SOURCE;
        use crate::{SnapshotOptIn::*, source_id};

        match opt_in {
            SharedResources => &[source_id::SHARED_RESOURCE_DETAILS],
            RequestMemory => &[source_id::CURRENT_REQUEST_MEMORY],
            SessionMemory => &[source_id::SESSION_MEMORY],
            PageWaitTargets => &[],
            TaskSpace => &[],
            MemoryFailures => &[],
            NativeFailures => &[source_id::NATIVE_FAILURES, MYSQL_SCHEDULED_EVENTS_SOURCE],
        }
    }

    fn snapshot_opt_in_has_evidence(&self, opt_in: crate::SnapshotOptIn, snapshot: &crate::SnapshotDraft) -> bool {
        use crate::{SnapshotOptIn::*, facts::mysql};
        match opt_in {
            SessionMemory => mysql::session_memory(snapshot).is_some(),
            NativeFailures => mysql::error_log(snapshot).is_some() || mysql::scheduled_events(snapshot).is_some(),
            RequestMemory | PageWaitTargets | TaskSpace | MemoryFailures | SharedResources => false,
        }
    }

    fn editor_catalog_queries(&self) -> Option<EditorCatalogQueries> {
        Some(EDITOR_CATALOG)
    }

    fn commit_counter_kind(
        &self,
        source: &str,
        set: &crate::telemetry::NativeCounterSet,
        counter: &crate::telemetry::NativeCounterSample,
    ) -> Option<crate::CommitPipelineCounterKind> {
        commit_pipeline::counter_kind(source, set, counter)
    }

    fn operational_dashboard(&self) -> OperationalDashboard {
        OperationalDashboard::ReplicaLag {
            empty_status: crate::TileStatus::Good,
            empty_message: key!("view.dashboard.replication.none_mysql"),
        }
    }

    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::InstrumentedWaits
    }

    fn normalize_native_settings_version(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        raw_version: &str,
    ) -> Option<String> {
        use crate::telemetry::NativeSettingsFormat;
        fn canonical_number(value: &str) -> Option<u32> {
            let number = value.parse::<u32>().ok()?;
            (number.to_string() == value).then_some(number)
        }
        fn numeric_triplet(value: &str) -> Option<[u32; 3]> {
            let parts = value.split('.').collect::<Vec<_>>();
            if parts.len() != 3 {
                return None;
            }
            let version = [canonical_number(parts[0])?, canonical_number(parts[1])?, canonical_number(parts[2])?];
            (version[0] > 0).then_some(version)
        }
        fn build_suffix(value: &str) -> bool {
            !value.is_empty()
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'+' | b'~'))
        }
        match format {
            NativeSettingsFormat::MysqlGlobalVariables => {
                if raw_version.to_ascii_lowercase().contains("mariadb") {
                    return None;
                }
                let (numeric, suffix) = raw_version
                    .split_once('-')
                    .map_or((raw_version, None), |(numeric, suffix)| (numeric, Some(suffix)));
                if suffix.is_some_and(|suffix| !build_suffix(suffix)) {
                    return None;
                }
                numeric_triplet(numeric).map(|_| raw_version.to_owned())
            }
            NativeSettingsFormat::MariaDbGlobalVariables => {
                let version = raw_version.strip_prefix("5.5.5-").unwrap_or(raw_version);
                let (numeric, suffix) = version.split_once("-MariaDB")?;
                numeric_triplet(numeric)?;
                if !suffix.is_empty() && (!suffix.starts_with('-') || !build_suffix(&suffix[1..])) {
                    return None;
                }
                Some(version.into())
            }
            _ => None,
        }
    }

    fn native_wait_class(&self, native_type: &str) -> Option<crate::telemetry::WaitClass> {
        wait_instrument(native_type).map(|(class, _)| class)
    }

    fn connection_outcome_profile(
        &self,
        source: &str,
        counters: &crate::telemetry::NativeCounterSet,
    ) -> Option<crate::ConnectionOutcomeProfile> {
        connection_outcomes::profile(source, counters)
    }

    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        if !change.index.is_disabled {
            return change.separate_index(|| {
                t!("common.widen_index.no_include", engine = portable::PROFILE.server_policy(change.server()).name())
            });
        }
        let index = &change.index;
        let target = portable::PROFILE.dialect().qualified(&[&index.schema, &index.table]);
        let name = portable::PROFILE.dialect().quote(&index.name);
        let (visibility, summary) = match index_visibility(change.server()) {
            IndexVisibility::Ignored => ("NOT IGNORED", t!("common.bring_back.mariadb", index = &index.name)),
            IndexVisibility::Invisible => ("VISIBLE", t!("common.bring_back.mysql", index = &index.name)),
        };
        change.restore(Some(format!("ALTER TABLE {target} ALTER INDEX {name} {visibility};")), summary)
    }

    fn wait_report_notes(
        &self,
        snapshot: &crate::SnapshotDraft,
        _scope: crate::WaitScope,
        _io_timing_change: Option<&SettingChange>,
    ) -> Vec<String> {
        if !snapshot.server.has(Capability::PerformanceSchema) {
            vec![t!(
                "view.waits.note.mysql_no_performance_schema",
                server = portable::PROFILE.server_policy(&snapshot.server).name(),
                now = t!("core.dashboard.tile.now")
            )]
        } else {
            vec![t!("view.waits.note.mysql", server = portable::PROFILE.server_policy(&snapshot.server).name())]
        }
    }
}

mod commit_pipeline;
