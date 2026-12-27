//! The options of the scan command that name a saved capture of SQL Server's.
use culprit_model::catalog_key;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachOption {
    pub name: &'static str,
    /// The catalog key of its help.
    pub help: &'static str,
}

pub const NUMA_NODES: AttachOption =
    AttachOption { name: "numa-nodes-capture", help: catalog_key!("view.numa_nodes.intake") };
pub const CHANGE_DATA_CAPTURE: AttachOption =
    AttachOption { name: "cdc-capture", help: catalog_key!("view.change_capture.history.intake") };
pub const CHANGE_FEED: AttachOption =
    AttachOption { name: "change-feed-capture", help: catalog_key!("view.change_capture.history.intake") };
pub const MANAGED_INSTANCE_RESOURCES: AttachOption =
    AttachOption { name: "managed-instance-resources-capture", help: catalog_key!("view.mi_resources.intake") };
pub const HYPERSCALE_LOG_COMPONENTS: AttachOption = AttachOption {
    name: "hyperscale-log-components-capture",
    help: catalog_key!("view.hyperscale_log_components.intake.observation"),
};
pub const MEMORY_CLERKS: AttachOption =
    AttachOption { name: "memory-clerks-capture", help: catalog_key!("collected.memory_clerks.intake.observation") };
pub const TEMPDB_METADATA_MEMORY: AttachOption = AttachOption {
    name: "tempdb-metadata-memory-capture",
    help: catalog_key!("view.tempdb_metadata_memory.intake.observation"),
};
pub const POOL_SETTINGS: AttachOption =
    AttachOption { name: "pool-settings-capture", help: catalog_key!("view.pool_settings.intake.observation") };
