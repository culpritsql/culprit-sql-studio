use super::*;
mod setting;

mod resources;
mod wait_counters;

columns! {
    Resource {
        sample_at => "SampleAt": required Timestamp,
        data_io_accounting => "DataIoAccounting": required String,
        replica_id => "ReplicaId": optional String,
        replica_role => "ReplicaRole": optional JsonContainer,
        native_sample => "NativeSample": optional JsonContainer,
        metrics => "Metrics": required JsonContainer,
    }
}

columns! {
    WaitCounter {
        native_source => "NativeSource": required String,
        wait_type => "WaitType": required String,
        wait_mechanism => "WaitMechanism": optional JsonContainer,
        measurement_scope => "MeasurementScope": required String,
        reset_kind => "ResetKind": required String,
        reset_value => "ResetValue": optional String,
        waiting_tasks => "WaitingTasks": required ExactCounter,
        wait_time_ms => "WaitTimeMs": required ExactCounter,
        signal_wait_time_ms => "SignalWaitTimeMs": required ExactCounter,
        max_wait_time_ms => "MaxWaitTimeMs": required ExactCounter,
    }
}

columns! {
    Setting {
        native_source => "NativeSource": required String,
        setting_namespace => "SettingNamespace": required String,
        setting_name => "SettingName": required String,
        measurement_scope => "MeasurementScope": required String,
        setting_nature => "SettingNature": required String,
        configured_value => "ConfiguredValue": optional String,
        active_value => "ActiveValue": optional String,
        secondary_value => "SecondaryValue": optional String,
        native_unit => "NativeUnit": optional String,
        native_context => "NativeContext": optional String,
        native_value_source => "NativeValueSource": optional String,
        pending_restart => "PendingRestart": optional Bool,
        native_is_default => "NativeIsDefault": optional Bool,
        default_value => "DefaultValue": optional String,
        default_source => "DefaultSource": required String,
    }
}

pub fn resources(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritResourceSamplesV2", common.iter().chain(Resource::FIELDS).copied())
}
pub fn wait_counters(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritWaitCountersV1", common.iter().chain(WaitCounter::FIELDS).copied())
}
pub fn settings(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritSettingsV1", common.iter().chain(Setting::FIELDS).copied())
}
