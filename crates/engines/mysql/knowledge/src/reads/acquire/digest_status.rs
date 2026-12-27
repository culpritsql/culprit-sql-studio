//! One server observation shared by the statement workload and the public status settings.
use crate::{
    catalog::{STATEMENT_STATUS_CONSUMERS_SQL, UNTRACKED_STATEMENTS_SQL, decode_consumer_status_settings},
    reads::{session::QueryRead, variables},
    settings::{DIGEST_LOST, UNTRACKED_MS, UNTRACKED_STATEMENTS, VariableSet},
    workload::decode_statement_consumers,
};
use culprit_model::catalog::Setting;

#[derive(Default)]
pub(super) struct ServerDigestStatus {
    lost: Option<u64>,
    calls: Option<u64>,
    pub(super) untracked_ms: Option<f64>,
    consumers: Vec<Setting>,
    pub(super) cpu_enabled: bool,
    pub(super) partial: bool,
}

impl ServerDigestStatus {
    pub(super) async fn read(conn: &mut impl QueryRead) -> Self {
        let mut status = Self::default();
        let lost = variables::records(conn, VariableSet::Status, &["Performance_schema_digest_lost"]).await;
        if let Ok([row]) = lost.as_deref()
            && row.string("variable_name").eq_ignore_ascii_case(DIGEST_LOST)
        {
            status.lost = row.unsigned("value").ok().flatten();
        }
        status.partial = status.lost.is_none();

        // A missing catch-all row is an observed absence. An unreadable row gives no bound.
        match conn.read(UNTRACKED_STATEMENTS_SQL, vec![], 2).await.as_deref() {
            Ok([]) => {}
            Ok([row]) => {
                status.calls = row.unsigned("calls").ok().flatten();
                status.untracked_ms = row.unsigned("total_ps").ok().flatten().map(|ps| ps as f64 / 1e9);
                status.partial |= status.calls.is_none() || status.untracked_ms.is_none();
            }
            _ => status.partial = true,
        }

        let consumers = conn.read(STATEMENT_STATUS_CONSUMERS_SQL, vec![], 6).await;
        match consumers.and_then(|rows| Ok((decode_statement_consumers(&rows)?, rows))) {
            Ok((consumers, rows)) => {
                status.cpu_enabled = consumers.cpu_enabled && consumers.digest_enabled;
                status.consumers = decode_consumer_status_settings(&rows);
            }
            Err(_) => status.partial = true,
        }
        status
    }

    pub(super) fn settings(self) -> Vec<Setting> {
        let mut settings = Vec::new();
        for (name, value) in [
            (DIGEST_LOST, self.lost.map(|lost| lost.to_string())),
            (UNTRACKED_STATEMENTS, self.calls.map(|calls| calls.to_string())),
            (UNTRACKED_MS, self.untracked_ms.map(|ms| ms.to_string())),
        ] {
            if let Some(value) = value {
                settings.push(Setting { name: name.into(), value, default_value: None, scope: "status".into() });
            }
        }
        settings.extend(self.consumers);
        settings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::{
        session::{Rec, Value},
        testing::{Read, complete},
    };

    fn overflow(ps: Value) -> Rec {
        Rec::from_values(vec![("calls", 12u64.into()), ("total_ps", ps)])
    }

    #[test]
    fn one_overflow_read_supplies_settings_and_workload_while_the_server_changes() {
        let lost = Rec::from_values(vec![("variable_name", DIGEST_LOST.into()), ("value", 0u64.into())]);
        let mut reader = Read::with(vec![
            Ok(vec![lost]),
            Ok(vec![overflow(25_000_000_000_000u64.into())]),
            Ok(Vec::new()),
            Ok(vec![overflow(40_000_000_000_000u64.into())]),
        ]);
        let status = complete(ServerDigestStatus::read(&mut reader));
        assert!(!status.partial);
        assert_eq!(status.untracked_ms, Some(25_000.0));
        let settings = status.settings();
        assert_eq!(Setting::named(&settings, UNTRACKED_MS).unwrap().value, "25000");
        assert_eq!(Setting::named(&settings, DIGEST_LOST).unwrap().value, "0");
        assert_eq!(reader.queries.iter().filter(|(sql, _, _)| sql == UNTRACKED_STATEMENTS_SQL).count(), 1);
        assert_eq!(reader.replies.len(), 1);
    }

    /// The server counts the CPU time of a statement only while it counts the statement itself.
    #[test]
    fn cpu_time_needs_the_consumer_of_the_statements_too() {
        let digests = ["global_instrumentation", "thread_instrumentation", "statements_digest"];
        let cpu_enabled = |cpu: bool, digests: &[&str]| {
            let names = digests.iter().copied().chain(cpu.then_some("events_statements_cpu"));
            let rows = names.map(|name| Rec::from_values(vec![("name", name.into()), ("enabled", "YES".into())]));
            let mut reader = Read::with(vec![Ok(Vec::new()), Ok(Vec::new()), Ok(rows.collect())]);
            complete(ServerDigestStatus::read(&mut reader)).cpu_enabled
        };
        assert!(cpu_enabled(true, &digests));
        assert!(!cpu_enabled(true, &digests[..2]));
        assert!(!cpu_enabled(false, &digests));
    }

    #[test]
    fn unavailable_fields_are_omitted_while_independent_observations_survive() {
        let mut reader = Read::with(vec![Ok(Vec::new()), Ok(vec![overflow(Value::Null)]), Ok(Vec::new())]);
        let status = complete(ServerDigestStatus::read(&mut reader));
        assert!(status.partial);
        assert_eq!(status.untracked_ms, None);
        let settings = status.settings();
        assert!(Setting::named(&settings, UNTRACKED_MS).is_none());
        assert!(Setting::named(&settings, DIGEST_LOST).is_none());
        assert_eq!(Setting::named(&settings, UNTRACKED_STATEMENTS).unwrap().value, "12");
    }
}
