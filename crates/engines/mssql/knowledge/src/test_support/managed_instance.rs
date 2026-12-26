//! One measured interval of a managed instance, and the history that it is from.
use crate::{
    read_sources::resources::MANAGED_INSTANCE_RESOURCES,
    resources::managed_instance::{MssqlManagedInstanceResourceHistory, MssqlManagedInstanceResourceSample},
};
use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind, StateSourceCoverage};
use culprit_mssql_portable::reports::catalog::MssqlCatalogAvailability;
use culprit_mssql_portable::reports::managed_instance::MssqlManagedInstanceResourceLayout;
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};

pub fn layout() -> MssqlManagedInstanceResourceLayout {
    let value = MssqlCatalogAvailability::Available;
    MssqlManagedInstanceResourceLayout {
        interval: value,
        cpu: value,
        virtual_core_count: value,
        reserved_storage_mb: value,
        storage_space_used_mb: value,
        io_request: value,
        io_bytes_read: value,
        io_bytes_written: value,
        resource_type: value,
        resource_name: value,
        sku: value,
        hardware_generation: value,
    }
}

pub fn measurement() -> MssqlManagedInstanceResourceSample {
    MssqlManagedInstanceResourceSample {
        started_at: "2020-01-01T06:00:00.000000000Z".into(),
        ended_at: "2020-01-01T06:00:15.000000000Z".into(),
        avg_cpu_percent: Some("12.34".into()),
        virtual_core_count: Some("8".into()),
        reserved_storage_mb: Some("9223372036854775807".into()),
        storage_space_used_mb: Some("9007199254740992.25".into()),
        io_request: Some("9007199254740993".into()),
        io_bytes_read: Some("9223372036854775807".into()),
        io_bytes_written: Some("0".into()),
        resource_type: Some("managed_instance".into()),
        resource_name: Some("private-mi".into()),
        sku: Some("General Purpose".into()),
        hardware_generation: None,
    }
}

/// The minute of the history around [`measurement`], read ten minutes later by a process of its own.
pub fn history() -> MssqlManagedInstanceResourceHistory {
    let owner = SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("private-current-machine"),
        native: NativeIdentity::new("private-current-instance"),
    };
    let observed_at = "2020-01-01T06:10:00Z";
    MssqlManagedInstanceResourceHistory {
        from: "2020-01-01T06:00:00Z".into(),
        until: "2020-01-01T06:01:00Z".into(),
        native_engine_edition: 8,
        observed_at: observed_at.into(),
        current_reader: Some(Box::new(NativeReadContext {
            target: CollectionTarget::Shared(owner.clone()),
            partition: SourcePartition::InstanceLocal {
                member: Some(owner),
                epoch: Some("private-current-process".into()),
            },
            observed_from: observed_at.into(),
            observed_until: observed_at.into(),
            database_writable: None,
        })),
        coverage: StateSourceCoverage::collected(MANAGED_INSTANCE_RESOURCES.id.into(), 1),
        native_rows: 1,
        layout: layout(),
    }
}
