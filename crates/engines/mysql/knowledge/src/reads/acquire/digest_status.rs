//! One server observation shared by the statement workload and the public status settings.
use crate::{
    catalog::{STATEMENT_STATUS_CONSUMERS_SQL, UNTRACKED_STATEMENTS_SQL, decode_consumer_status_settings},
    prepared_runs::PreparedLook,
    reads::{Flavor, session::QueryRead, variables},
    settings::{DIGEST_LOST, UNTRACKED_MS, UNTRACKED_STATEMENTS, VariableSet},
    workload::decode_statement_consumers,
};
use culprit_model::{Result, catalog::Setting, coverage::PreparedRuns};

#[derive(Default)]
pub(super) struct ServerDigestStatus {
    lost: Option<u64>,
    calls: Option<u64>,
    pub(super) untracked_ms: Option<f64>,
    /// What clients ran prepared, and its time if the digests were counted for as long.
    pub(super) prepared: Option<PreparedRuns>,
    pub(super) prepared_ms: Option<f64>,
    consumers: Vec<Setting>,
    pub(super) cpu_enabled: bool,
    pub(super) partial: bool,
}

impl ServerDigestStatus {
    pub(super) async fn read(conn: &mut impl QueryRead, flavor: Flavor, version: &str) -> Self {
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
        status.partial |= status.read_prepared(conn, flavor, version).await.is_err();
        status
    }

    async fn read_prepared(&mut self, conn: &mut impl QueryRead, flavor: Flavor, version: &str) -> Result<()> {
        let Some(look) = PreparedLook::read(conn, flavor, version).await? else { return Ok(()) };
        self.prepared = look.runs(None);
        if self.prepared.is_some() {
            self.prepared_ms = look.time_beside_the_digests(conn).await?;
        }
        Ok(())
    }

    /// The time of everything that the server ran and has under no digest.
    pub(super) fn time_without_a_digest(&self) -> Option<f64> {
        [self.untracked_ms, self.prepared_ms].into_iter().flatten().reduce(|all, more| all + more)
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
    use crate::prepared_runs;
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
        let status = complete(ServerDigestStatus::read(&mut reader, Flavor::Mysql, "9.7.1"));
        assert!(!status.partial);
        assert_eq!(status.untracked_ms, Some(25_000.0));
        let settings = status.settings();
        assert_eq!(Setting::named(&settings, UNTRACKED_MS).unwrap().value, "25000");
        assert_eq!(Setting::named(&settings, DIGEST_LOST).unwrap().value, "0");
        assert_eq!(reader.queries.iter().filter(|(sql, _, _)| sql == UNTRACKED_STATEMENTS_SQL).count(), 1);
        assert_eq!(reader.replies.len(), 1);
    }

    /// The time of a statement is then a smaller part of what the server did.
    #[test]
    fn what_clients_prepared_has_no_digest_and_its_time_counts_beside_them() {
        let status = |digests: u64, overflow_ps: Option<u64>| {
            let overflow = overflow_ps.map(|ps| overflow(ps.into()));
            let prepared = prepared_runs::row("2026-12-01T10:00:00Z", [3, 2_000, 9_000, 400]);
            let mut reader = Read::with(vec![
                Ok(Vec::new()),
                Ok(overflow.into_iter().collect()),
                Ok(Vec::new()),
                Ok(vec![prepared]),
                Ok(vec![Rec::from_values(vec![("runs", digests.into())])]),
            ]);
            complete(ServerDigestStatus::read(&mut reader, Flavor::Mysql, "8.4.13"))
        };
        let both = status(400, Some(5_000_000_000));
        assert_eq!(both.prepared.as_ref().map(|runs| runs.runs), Some(3));
        assert_eq!((both.untracked_ms, both.time_without_a_digest()), (Some(5.0), Some(7.0)));
        assert_eq!(status(400, None).time_without_a_digest(), Some(2.0));
        let emptied = status(40, None);
        assert_eq!((emptied.prepared.is_some(), emptied.time_without_a_digest()), (true, None));
    }

    #[test]
    fn a_scan_without_an_answer_about_prepared_runs_says_that_it_lacks_something() {
        let denied = || Err(culprit_model::Error::new(culprit_model::ErrorCode::PermissionDenied, "denied"));
        let status = |version, prepared| {
            let lost = Rec::from_values(vec![("variable_name", DIGEST_LOST.into()), ("value", 0u64.into())]);
            let mut reader = Read::with(vec![Ok(vec![lost]), Ok(Vec::new()), Ok(Vec::new()), prepared]);
            complete(ServerDigestStatus::read(&mut reader, Flavor::Mysql, version)).partial
        };
        assert!(status("8.4.13", denied()) && !status("9.7.1", denied()), "only the older one is asked");
    }

    /// The server counts the CPU time of a statement only while it counts the statement itself.
    #[test]
    fn cpu_time_needs_the_consumer_of_the_statements_too() {
        let digests = ["global_instrumentation", "thread_instrumentation", "statements_digest"];
        let cpu_enabled = |cpu: bool, digests: &[&str]| {
            let names = digests.iter().copied().chain(cpu.then_some("events_statements_cpu"));
            let rows = names.map(|name| Rec::from_values(vec![("name", name.into()), ("enabled", "YES".into())]));
            let mut reader = Read::with(vec![Ok(Vec::new()), Ok(Vec::new()), Ok(rows.collect())]);
            complete(ServerDigestStatus::read(&mut reader, Flavor::Mysql, "9.7.1")).cpu_enabled
        };
        assert!(cpu_enabled(true, &digests));
        assert!(!cpu_enabled(true, &digests[..2]));
        assert!(!cpu_enabled(false, &digests));
    }

    #[test]
    fn unavailable_fields_are_omitted_while_independent_observations_survive() {
        let mut reader = Read::with(vec![Ok(Vec::new()), Ok(vec![overflow(Value::Null)]), Ok(Vec::new())]);
        let status = complete(ServerDigestStatus::read(&mut reader, Flavor::Mysql, "9.7.1"));
        assert!(status.partial);
        assert_eq!(status.untracked_ms, None);
        let settings = status.settings();
        assert!(Setting::named(&settings, UNTRACKED_MS).is_none());
        assert!(Setting::named(&settings, DIGEST_LOST).is_none());
        assert_eq!(Setting::named(&settings, UNTRACKED_STATEMENTS).unwrap().value, "12");
    }
}
