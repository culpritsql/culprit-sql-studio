//! One failed memory request, with the documents the server attached.
use crate::memory_failures::{MemoryFailureJsonDocument, MssqlOutOfMemoryObservation};

pub fn observation() -> MssqlOutOfMemoryObservation {
    MssqlOutOfMemoryObservation {
        position: 0,
        event_time_without_offset: "2026-11-13T10:00:00.003".into(),
        oom_cause: 1,
        oom_cause_desc: "native reported cause".into(),
        oom_factor: 2,
        oom_factor_desc: "native diagnostic factor".into(),
        available_physical_memory_mb: -1,
        process_memory_usage_mb: i32::MAX,
        non_sos_memory_usage_mb: 15,
        committed_memory_target_mb: 20,
        committed_memory_mb: 18,
        allocation_potential_memory_mb: i32::MIN,
        initial_job_object_memory_limit_mb: None,
        current_job_object_memory_limit_mb: Some(-1),
        possible_non_sos_leaked_memory_mb: Some(0),
        oom_resource_pools: Some(MemoryFailureJsonDocument::from_raw("null").unwrap()),
        top_memory_clerks: Some(
            MemoryFailureJsonDocument::from_raw(
                r#"[{"clerk_type_name":"native-clerk","page_allocated_mb":-1,"future_member":{"value":null}}]"#,
            )
            .unwrap(),
        ),
        top_resource_pools: None,
        possible_leaked_memory_clerks: Some(MemoryFailureJsonDocument::from_raw("{unfinished").unwrap()),
    }
}
