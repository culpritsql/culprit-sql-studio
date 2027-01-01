//! A database of which one poll after the other can't be used, for whatever reason. All its incidents stand still then,
//! and none opens. What only a single incident can't take is counted in `refused_in_a_row`.
use culprit_checks::following::REFUSED_SAMPLES;
use culprit_collector::health::Standstill;
use culprit_protocol::DiagnosisRefusal;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

/// By then nobody reads this database any more, or the next polls would have said something else.
const FORGOTTEN_AFTER_MS: i64 = 24 * 60 * 60_000;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Lost {
    in_a_row: u32,
    first_ms: i64,
    last_ms: i64,
    /// Why the newest of them can't be used.
    why: DiagnosisRefusal,
}

/// By connection, since the last poll that was diagnosed. It outlives a restart.
#[derive(Default, Serialize, Deserialize)]
#[serde(transparent)]
pub(super) struct LostPolls(BTreeMap<String, Lost>);

impl LostPolls {
    /// One more poll of this connection is done, and `lost` says why nothing of it was used. Whether that is news.
    pub fn done(&mut self, connection: &str, lost: Option<&DiagnosisRefusal>, now_ms: i64) -> bool {
        let Some(why) = lost else { return self.0.remove(connection).is_some() };
        self.0.retain(|_, lost| now_ms.abs_diff(lost.last_ms) < FORGOTTEN_AFTER_MS.unsigned_abs());
        let first = Lost { in_a_row: 0, first_ms: now_ms, last_ms: now_ms, why: why.clone() };
        let lost = self.0.entry(connection.to_owned()).or_insert(first);
        (lost.in_a_row, lost.last_ms) = (lost.in_a_row.saturating_add(1), now_ms);
        lost.why.clone_from(why);
        true
    }

    /// One or two lost polls can be an exception, just as for a single incident.
    fn standstills(&self) -> BTreeMap<String, Standstill> {
        let long = self.0.iter().filter(|(_, lost)| lost.in_a_row >= REFUSED_SAMPLES);
        long.map(|(connection, lost)| {
            (connection.clone(), Standstill { since_ms: lost.first_ms, why: lost.why.clone() })
        })
        .collect()
    }
}

#[derive(Clone, Default)]
pub(super) struct SharedLostPolls(Arc<Mutex<LostPolls>>);

impl SharedLostPolls {
    /// A damaged list begins anew. The next polls say it again.
    pub fn from_json(saved: &str) -> Self {
        Self(Arc::new(Mutex::new(serde_json::from_str(saved).unwrap_or_default())))
    }

    pub fn lock(&self) -> MutexGuard<'_, LostPolls> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(&*self.lock()).unwrap_or_else(|_| "{}".into())
    }

    pub fn standstills(&self) -> BTreeMap<String, Standstill> {
        self.lock().standstills()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: i64 = 60_000;

    #[test]
    fn the_third_lost_poll_in_a_row_names_the_first_and_one_that_is_diagnosed_ends_it() {
        let mut polls = LostPolls::default();
        let (clock, rule) = (
            DiagnosisRefusal::ClockWentBack,
            DiagnosisRefusal::Content { rule: Some("diagnostic.commit.rows".into()) },
        );
        assert!(!polls.done("orders", None, 0), "nothing was wrong");
        assert!(polls.done("orders", Some(&clock), MINUTE) && polls.done("orders", Some(&clock), 2 * MINUTE));
        assert!(polls.standstills().is_empty());
        polls.done("billing", Some(&rule), 2 * MINUTE);
        assert!(polls.done("orders", Some(&rule), 3 * MINUTE));
        let expected = Standstill { since_ms: MINUTE, why: rule.clone() };
        assert_eq!(polls.standstills(), BTreeMap::from([("orders".to_owned(), expected)]));

        assert!(polls.done("orders", None, 4 * MINUTE));
        polls.done("orders", Some(&rule), 5 * MINUTE);
        polls.done("orders", Some(&rule), 6 * MINUTE);
        assert!(polls.standstills().is_empty(), "the count begins anew");
    }

    #[test]
    fn a_database_that_nobody_reads_any_more_leaves_the_list_after_a_day() {
        let mut polls = LostPolls::default();
        let clock = DiagnosisRefusal::ClockWentBack;
        polls.done("orders", Some(&clock), 0);
        polls.done("billing", Some(&clock), FORGOTTEN_AFTER_MS - 1);
        assert!(polls.0.contains_key("orders"));
        polls.done("billing", Some(&clock), FORGOTTEN_AFTER_MS);
        assert_eq!(polls.0.keys().collect::<Vec<_>>(), ["billing"]);
    }
}
