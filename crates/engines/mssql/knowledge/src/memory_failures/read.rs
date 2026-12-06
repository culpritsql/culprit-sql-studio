use super::*;
use crate::row::{NativeRow, integer, invalid_data, optional_signed_integer, optional_text, signed_integer, text};
use culprit_model::{Error, ErrorCode};

pub const NATIVE_OBJECT: &str = "sys.dm_os_out_of_memory_events";
pub const PLATFORM_SQL: &str = "SELECT /* culprit */ CAST(SERVERPROPERTY('EngineEdition') AS int) AS edition";
const EVENT_TIME: &str = "event_time";
const CAUSE: &str = "oom_cause";
const CAUSE_DESCRIPTION: &str = "oom_cause_desc";
const FACTOR: &str = "oom_factor";
const FACTOR_DESCRIPTION: &str = "oom_factor_desc";

#[derive(Clone, Copy)]
enum MemoryField {
    AvailablePhysical,
    ProcessUsage,
    NonSosUsage,
    CommittedTarget,
    Committed,
    AllocationPotential,
    InitialJobLimit,
    CurrentJobLimit,
    PossibleNonSosLeak,
}
impl MemoryField {
    const ALL: [Self; 9] = [
        Self::AvailablePhysical,
        Self::ProcessUsage,
        Self::NonSosUsage,
        Self::CommittedTarget,
        Self::Committed,
        Self::AllocationPotential,
        Self::InitialJobLimit,
        Self::CurrentJobLimit,
        Self::PossibleNonSosLeak,
    ];
    fn column(self) -> &'static str {
        match self {
            Self::AvailablePhysical => "available_physical_memory_mb",
            Self::ProcessUsage => "process_memory_usage_mb",
            Self::NonSosUsage => "non_sos_memory_usage_mb",
            Self::CommittedTarget => "committed_memory_target_mb",
            Self::Committed => "committed_memory_mb",
            Self::AllocationPotential => "allocation_potential_memory_mb",
            Self::InitialJobLimit => "initial_job_object_memory_limit_mb",
            Self::CurrentJobLimit => "current_job_object_memory_limit_mb",
            Self::PossibleNonSosLeak => "possible_non_sos_leaked_memory_mb",
        }
    }
    fn required(self, row: &NativeRow) -> Result<i32> {
        i32::try_from(signed_integer(row, self.column())?).map_err(|_| invalid_data())
    }
    fn optional(self, row: &NativeRow) -> Result<Option<i32>> {
        optional_signed_integer(row, self.column())?
            .map(|value| i32::try_from(value).map_err(|_| invalid_data()))
            .transpose()
    }
}
#[derive(Clone, Copy)]
enum JsonField {
    OomPools,
    TopClerks,
    TopPools,
    PossibleLeakedClerks,
}
impl JsonField {
    const ALL: [Self; 4] = [Self::OomPools, Self::TopClerks, Self::TopPools, Self::PossibleLeakedClerks];
    fn column(self) -> &'static str {
        match self {
            Self::OomPools => "oom_resource_pools",
            Self::TopClerks => "top_memory_clerks",
            Self::TopPools => "top_resource_pools",
            Self::PossibleLeakedClerks => "possible_leaked_memory_clerks",
        }
    }
    fn decode(self, row: &NativeRow) -> Result<Option<MemoryFailureJsonDocument>> {
        optional_text(row, self.column())?.map(MemoryFailureJsonDocument::from_raw).transpose()
    }
}
pub fn history_sql() -> String {
    let columns = MemoryField::ALL
        .into_iter()
        .map(MemoryField::column)
        .chain(JsonField::ALL.into_iter().map(JsonField::column))
        .collect::<Vec<_>>()
        .join(",");
    // TOP bounds native rows without introducing a sort or a diagnostic memory grant. All JSON remains bounded
    // native nvarchar(4000); decoding happens in Culprit, not through OPENJSON/XQuery on the affected engine.
    format!(
        "SELECT TOP (@P1) /* culprit */ CONVERT(varchar(23),{EVENT_TIME},126) AS {EVENT_TIME},
        {CAUSE},{CAUSE_DESCRIPTION},{FACTOR},{FACTOR_DESCRIPTION},{columns}
        FROM {NATIVE_OBJECT} OPTION(MAXDOP 1)"
    )
}

pub fn qualify_read_error(error: Error) -> Error {
    if error.code == ErrorCode::PermissionDenied && error.detail.is_none() {
        error.with_hint(culprit_model::message!("provider.mssql.memory_failures.permissions"))
    } else {
        error
    }
}

impl MssqlOutOfMemoryObservation {
    pub fn decode(row: &NativeRow, position: usize) -> Result<Self> {
        let observation = Self {
            position: u32::try_from(position).map_err(|_| invalid_data())?,
            event_time_without_offset: text(row, EVENT_TIME)?,
            oom_cause: u8::try_from(integer(row, CAUSE)?).map_err(|_| invalid_data())?,
            oom_cause_desc: text(row, CAUSE_DESCRIPTION)?,
            oom_factor: u8::try_from(integer(row, FACTOR)?).map_err(|_| invalid_data())?,
            oom_factor_desc: text(row, FACTOR_DESCRIPTION)?,
            available_physical_memory_mb: MemoryField::AvailablePhysical.required(row)?,
            process_memory_usage_mb: MemoryField::ProcessUsage.required(row)?,
            non_sos_memory_usage_mb: MemoryField::NonSosUsage.required(row)?,
            committed_memory_target_mb: MemoryField::CommittedTarget.required(row)?,
            committed_memory_mb: MemoryField::Committed.required(row)?,
            allocation_potential_memory_mb: MemoryField::AllocationPotential.required(row)?,
            initial_job_object_memory_limit_mb: MemoryField::InitialJobLimit.optional(row)?,
            current_job_object_memory_limit_mb: MemoryField::CurrentJobLimit.optional(row)?,
            possible_non_sos_leaked_memory_mb: MemoryField::PossibleNonSosLeak.optional(row)?,
            oom_resource_pools: JsonField::OomPools.decode(row)?,
            top_memory_clerks: JsonField::TopClerks.decode(row)?,
            top_resource_pools: JsonField::TopPools.decode(row)?,
            possible_leaked_memory_clerks: JsonField::PossibleLeakedClerks.decode(row)?,
        };
        if observation.is_valid() { Ok(observation) } else { Err(invalid_data()) }
    }
}
