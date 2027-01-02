//! Node-scoped wait observations use typed native wait classes and a deadline supplied by the session owner.
use super::{global, probe};
use crate::{
    activity::wait_class,
    family::session::{own_name, unseen_sessions},
};
use culprit_model::{
    Result,
    i18n::{MessageValue, ReportText},
    message, t,
    waits::{WaitClass, WaitSample, WaitStat},
};
use culprit_protocol::text_query::{NoticeRead, query};
use std::{
    collections::BTreeMap,
    future::Future,
    time::{Duration, Instant},
};

const MIN_SAMPLE_SECONDS: u32 = 1;
const MAX_SAMPLE_SECONDS: u32 = 60;

pub struct WaitWindow {
    seconds: u32,
}

impl WaitWindow {
    pub fn new(requested: u32) -> Result<Self> {
        let label = format!("{requested}s");
        if requested < MIN_SAMPLE_SECONDS {
            return Err(culprit_model::Error::invalid(t!("model.window_input.empty", text = &label)));
        }
        if requested > MAX_SAMPLE_SECONDS {
            return Err(culprit_model::Error::invalid(t!("model.window_input.too_long", text = &label)));
        }

        Ok(Self { seconds: requested })
    }

    pub fn duration(&self) -> Duration {
        Duration::from_secs(self.seconds.into())
    }

    pub async fn observe<F: Future<Output = ()>>(
        &self,
        session: &mut impl NoticeRead,
        now: impl Fn() -> Instant,
        sleep_until: impl Fn(Instant) -> F,
    ) -> Result<WaitSample> {
        let seconds = self.seconds;
        let p = probe::read_from(session).await?;
        let inventory = if p.global { Some(global::nodes_from(session).await?) } else { None };
        let started = now();
        let notices = session.notices();
        let mut counts = BTreeMap::<(WaitClass, Option<String>), f64>::new();
        let mut samples = 0.0;
        let mut partial = false;
        let mut hidden = 0;
        let sql = crate::activity::wait_samples_sql(p.oid, p.global);
        for tick in 0..=seconds {
            if tick > 0 && now().duration_since(started) >= self.duration() {
                break;
            }
            if tick > 0 {
                sleep_until(started + Duration::from_secs(tick.into())).await
            }
            let rows = query(session, &sql).await?;
            samples += 1.0;
            for row in rows {
                if row.flag("hidden") {
                    hidden = hidden.max(row.number("n").unwrap_or_default() as u64);
                    continue;
                }
                if row.text("state").is_none() {
                    partial = true;
                    continue;
                }
                let event = row.text("event");
                let kind = wait_class(&row.string("kind"), event.as_deref().unwrap_or_default());
                if let Some(n) = row.number("n").filter(|n| *n >= 0.0) {
                    *counts.entry((kind, event)).or_default() += n;
                } else {
                    partial = true;
                }
            }
        }
        if let Some(before) = inventory {
            let after = global::nodes_from(session).await;
            partial |= match after {
                Ok(nodes) => before != nodes,
                Err(error) if error.detail.is_none() => true,
                Err(error) => return Err(error),
            };
        }
        partial |= session.notices() != notices;
        let elapsed = now().duration_since(started).as_secs_f64();
        let active: f64 = counts.values().sum::<f64>() / samples;
        let mut categories: Vec<_> = counts
            .into_iter()
            .map(|((category, event), n)| WaitStat {
                mechanism: None,
                category: Some(category),
                wait_type: Some(event.unwrap_or_else(|| t!("provider.yugabyte.wait.unknown_event"))),
                wait_ms: Some(n / samples * elapsed * 1000.0),
                tasks: Some(n),
            })
            .collect();
        categories.sort_by(|a, b| b.wait_ms.partial_cmp(&a.wait_ms).unwrap_or(std::cmp::Ordering::Equal));
        let mut notes: Vec<ReportText> = vec![message!("provider.yugabyte.waits.weighted").into()];
        if hidden > 0 {
            let login = own_name(session, &culprit_yugabyte_portable::PROFILE).await?;
            notes.push(unseen_sessions(&login, hidden));
        }
        if partial {
            notes.push(message!("provider.yugabyte.waits.partial").into());
        }
        if !p.global {
            let scope = match p.node.as_deref() {
                Some(node) => message!("provider.yugabyte.waits.node_scope", node = node),
                None => message!("provider.yugabyte.waits.unknown_node_scope"),
            };
            notes.push(scope.into());
        }
        let seconds = MessageValue::Digits(seconds.to_string());
        Ok(WaitSample {
            engine: culprit_yugabyte_portable::ID,
            taken_at: p.identity.now,
            seconds: elapsed,
            method: if p.global {
                message!("provider.yugabyte.waits.method_cluster", seconds = seconds).into()
            } else {
                message!("provider.yugabyte.waits.method_node", seconds = seconds).into()
            },
            total_ms: active * elapsed * 1000.0,
            categories,
            signals: vec![],
            active_sessions: (!partial && hidden == 0).then_some(active),
            notes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::fixture::{NODE, Reader, probe, row};
    use std::cell::Cell;

    /// The sample left out the sessions of other logins without a word.
    #[tokio::test]
    async fn a_sample_counts_the_sessions_that_it_may_not_see() {
        let active =
            || row(&[("state", Some("active")), ("kind", Some("Cpu")), ("hidden", Some("f")), ("n", Some("1"))]);
        let hidden = row(&[("state", None), ("hidden", Some("t")), ("n", Some("3"))]);
        let unknown = row(&[("state", None), ("hidden", Some("f")), ("n", Some("1"))]);
        let partial = t!("provider.yugabyte.waits.partial");
        for (rows, busy, said) in [
            (
                vec![active(), hidden],
                None,
                Some("Culprit's login reader can't see what up to 3 sessions of other logins do"),
            ),
            (vec![active(), unknown], None, Some(partial.as_str())),
            (vec![active()], Some(1.0), None),
        ] {
            let login = row(&[("login", Some("reader"))]);
            let replies = [vec![probe(&[])], vec![row(&[("node", Some(NODE))])], rows, vec![login]];
            let mut reader = Reader { replies: replies.map(Ok).into(), ..Default::default() };
            let (start, seconds) = (Instant::now(), Cell::new(0));
            let clock = || start + Duration::from_secs(seconds.replace(seconds.get() + 1));
            let window = WaitWindow::new(1).unwrap();
            let sample = window.observe(&mut reader, clock, |_| std::future::ready(())).await.unwrap();
            assert_eq!(sample.active_sessions, busy);
            let notes: Vec<_> = sample.notes.iter().map(|note| note.as_str()).collect();
            let found = |said: &str| notes.iter().any(|note| note.starts_with(said));
            assert_eq!(
                found("Culprit's login"),
                said.is_some_and(|said| said.starts_with("Culprit's login")),
                "{notes:?}"
            );
            assert!(said.is_none_or(found), "{notes:?}");
        }
    }

    #[test]
    fn native_wait_classes_do_not_turn_unknown_events_into_cpu_or_rpc_time_into_client_io() {
        assert_eq!(wait_class("Cpu", "OnCpu_Active"), WaitClass::Cpu);
        assert_eq!(wait_class("RPCWait", "CatalogRead"), WaitClass::Rpc);
        assert_eq!(wait_class("DiskIO", "RocksDB_WriteToFile"), WaitClass::Storage);
        assert_eq!(wait_class("DiskIO", "WAL_Read"), WaitClass::Storage);
        assert_eq!(wait_class("RPCWait", "Raft_WaitingForReplication"), WaitClass::Log);
        assert_eq!(wait_class("WaitOnCondition", "LockedBatchEntry_Lock"), WaitClass::Lock);
        assert_eq!(wait_class("", ""), WaitClass::Other);
    }
}
