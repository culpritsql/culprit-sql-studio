//! The options of the scan command that name a saved capture of SQL Server's. The sections of labels and values have
//! theirs in [`crate::labelled`].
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
