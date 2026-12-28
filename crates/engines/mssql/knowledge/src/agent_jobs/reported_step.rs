//! SQL Server Agent step identity as reported by a client application name.
use culprit_model::plan::ActivityClient;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct ReportedMssqlAgentStep {
    pub job_id: String,
    pub step_id: String,
}

impl ReportedMssqlAgentStep {
    /// Decode SQL Server Agent's client `program_name` convention only when the owning engine is SQL Server.
    pub fn for_engine_client(engine: &culprit_model::EngineId, client: &ActivityClient) -> Option<Self> {
        culprit_model::record_native_lookup();
        (*engine == crate::ID).then(|| Self::from_client(client))?
    }

    /// Decode SQL Server Agent's client `program_name` convention (`SQLAgent - TSQL JobStep (Job 0x..., Step N)`).
    /// Any SQL client may supply `Application Name`, so this remains DB-reported client metadata rather than verified scheduler ownership.
    pub fn from_client(client: &ActivityClient) -> Option<Self> {
        let raw = client.application.as_deref()?.trim();
        let rest = raw.strip_prefix("SQLAgent - TSQL JobStep (Job 0x")?.strip_suffix(')')?;
        let (hex_job, step_id) = rest.split_once(", Step ")?;
        if hex_job.len() != 32
            || !hex_job.bytes().all(|byte| byte.is_ascii_hexdigit())
            || step_id.is_empty()
            || step_id.starts_with('0')
            || !step_id.bytes().all(|byte| byte.is_ascii_digit())
            || !step_id.parse::<i32>().is_ok_and(|step| step > 0)
        {
            return None;
        }
        let mut bytes = [0u8; 16];
        for (index, slot) in bytes.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&hex_job[index * 2..index * 2 + 2], 16).ok()?;
        }
        let job_id = format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            bytes[3],
            bytes[2],
            bytes[1],
            bytes[0],
            bytes[5],
            bytes[4],
            bytes[7],
            bytes[6],
            bytes[8],
            bytes[9],
            bytes[10],
            bytes[11],
            bytes[12],
            bytes[13],
            bytes[14],
            bytes[15]
        );
        Some(Self { job_id, step_id: step_id.to_owned() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sql_agent_tsql_step_program_name_decodes_mixed_endian_guid_and_refuses_malformed_or_zero_steps() {
        let client = ActivityClient {
            application: Some("SQLAgent - TSQL JobStep (Job 0x13121110212031304041505152535455, Step 2)   ".into()),
            user: Some("sa".into()),
            host: None,
        };
        assert_eq!(
            ReportedMssqlAgentStep::from_client(&client),
            Some(ReportedMssqlAgentStep { job_id: "10111213-2021-3031-4041-505152535455".into(), step_id: "2".into() })
        );
        assert!(ReportedMssqlAgentStep::for_engine_client(&crate::ID, &client).is_some());
        assert_eq!(
            ReportedMssqlAgentStep::for_engine_client(&culprit_model::EngineId::from_static("postgres"), &client),
            None
        );
        for invalid in [
            "Microsoft SQL Server Management Studio - Query",
            "SQLAgent - TSQL JobStep (Job 0x1é211110212031304041505152535455, Step 2)",
            "SQLAgent - TSQL JobStep (Job 0x1é21111021203130404150515253545, Step 2)",
            "SQLAgent - TSQL JobStep (Job 0x+F121110212031304041505152535455, Step 2)",
            "SQLAgent - TSQL JobStep (Job 0x131211102120313040415051525354, Step 1)",
            "SQLAgent - TSQL JobStep (Job 0x13121110212031304041505152535455, Step 0)",
            "SQLAgent - TSQL JobStep (Job 0x13121110212031304041505152535455, Step 01)",
            "SQLAgent - TSQL JobStep (Job 0xZZZZ1110212031304041505152535455, Step 1)",
        ] {
            let client = ActivityClient { application: Some(invalid.into()), user: None, host: None };
            assert_eq!(ReportedMssqlAgentStep::from_client(&client), None, "{invalid}");
        }
    }
}
