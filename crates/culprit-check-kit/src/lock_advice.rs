//! Present established lock evidence separately from advice about observing a statement's next wait.

use culprit_model::{
    Profile, ServerInfo,
    catalog::Setting,
    derived_diagnosis::{DerivedClaimKind, DerivedTransactionStart},
    disclosure::SqlDisclosure,
    format,
    i18n::{Message, MessageValue},
    message, t,
    workload::{QueryStat, Workload},
};

use culprit_protocol::derived_diagnosis::{explanation::IncidentExplanation, responsibility::StatementEvidence};

use crate::{evidence::LockAdvice, workload_finding::runs_of};

/// Its engine words the guess. A ticket is not a proved queue edge.
pub trait MetadataTicket {
    fn summary(&self, count: u32) -> String;
    fn explanation(&self) -> culprit_model::reports::blocking_explanations::BlockingExplanation;
}

/// What an engine can say about a queue in front of a lock.
pub enum QueueSubject<'a> {
    /// The server says who waits for whom, and this is how the engine names what they wait for.
    Proven(Message),
    /// The server only lists who has a lock and who wants one, so the engine words it as a guess.
    Ticket(&'a dyn MetadataTicket),
}

/// What an engine's lock is about.
pub trait OwnLockResource {
    fn subject(&self) -> QueueSubject<'_>;
    /// The same for a reader who may not see the original.
    fn redacted(&self, policy: SqlDisclosure) -> serde_json::Value;
}

/// Optional explanation and next step that an engine adds for one qualified, direct blocking edge.
pub trait OwnLockGuidance<Native> {
    fn focused_lock_guidance(
        head: &culprit_model::ActivityKey,
        wait_type: &str,
        lock: &culprit_protocol::activity::LockWait<Native>,
    ) -> Option<(Message, Message)>;
}

pub struct LockHolder {
    pub lead: String,
    pub sql: Option<culprit_model::AdviceSql>,
}

pub type CaptureWords = fn(&ServerInfo, &[Setting], Option<f64>, &Profile) -> LockHolder;

/// Says what an idle session ran last, and whether that can have taken the lock others wait for. The start of the
/// transaction is a hint. It proves nothing, so nobody may name a statement because of it. Without the start, it says only
/// what isn't known, and that is no claim. All of it is only a guess until the server shows who took the lock.
pub fn say_last_request_of_holder(
    words: &mut IncidentExplanation,
    began: Option<DerivedTransactionStart>,
    module: Option<&str>,
) {
    let kind = began.map(|_| DerivedClaimKind::Hypothesis);
    let began = match began {
        Some(DerivedTransactionStart::BeforeRequest) => "before",
        Some(DerivedTransactionStart::DuringRequest) => "during",
        None => "unknown",
    };
    let ran = module.map(|module| {
        message!("view.blocking.synthesis.idle_transaction.last_module", module = MessageValue::name(module))
    });
    let statement =
        message!("view.blocking.synthesis.idle_transaction.statement", began = MessageValue::keyword(began));
    words.doubt(statement.clone(), StatementEvidence::StatementTransaction, None);
    words.say(kind, Message::paragraph(ran.into_iter().chain([statement]).collect()));
}

#[allow(clippy::too_many_arguments)]
pub fn words<P, C, V, W>(
    advice: LockAdvice,
    server: &ServerInfo,
    settings: &[Setting],
    profile: &Profile,
    workload: Option<&Workload<P, C, V, W>>,
    query: &QueryStat<P, C, V, W>,
    waits: Option<f64>,
    log_waits: impl FnOnce(&ServerInfo, &[Setting], Option<f64>, &Profile) -> LockHolder,
) -> LockHolder {
    // What logs the next ones, by name: no settings are given for a statement that ran once or no longer runs.
    let log = || {
        let Ok(policy) = profile.server_policy(server) else {
            return String::new();
        };
        culprit_model::i18n::t(profile.lock_history(policy).label, &[])
    };
    match advice {
        LockAdvice::RanOnce => {
            let window = workload.map(|w| w.window_phrase()).unwrap_or_else(|| t!("support.lock_holder.the_window"));
            return LockHolder { lead: t!("support.lock_holder.ran_once", window = window, log = log()), sql: None };
        }
        LockAdvice::Stopped { rare } => {
            let lead = if rare {
                t!("support.lock_holder.stopped_rare", log = log())
            } else {
                t!("support.lock_holder.stopped")
            };
            return LockHolder { lead, sql: None };
        }
        LockAdvice::Live => return LockHolder { lead: t!("support.lock_holder.live"), sql: None },
        LockAdvice::Log => {}
    }
    let logged = log_waits(server, settings, None, profile);
    let window = workload.map(|w| w.window_phrase()).unwrap_or_default();
    let few = match waits {
        Some(n) => t!("support.lock_holder.few_waits", n = n.ceil(), count = format::count(n.ceil()), window = window),
        None => t!("support.lock_holder.few_runs", runs = runs_of(workload, query)),
    };
    LockHolder { lead: [few, logged.lead].join(" "), sql: logged.sql }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_start_of_a_transaction_says_where_its_lock_can_come_from() {
        let words = |began, module| {
            let mut words = IncidentExplanation::default();
            say_last_request_of_holder(&mut words, began, module);
            words
        };
        let said = |began, module| {
            let words = words(began, module);
            words
                .claims
                .iter()
                .map(|(_, claim)| claim)
                .chain(&words.limitations)
                .map(Message::render)
                .collect::<String>()
        };
        let unknown = "It isn't known which of its statements made the others wait.";
        assert_eq!(said(None, None), unknown);
        assert_eq!(said(None, Some("shop.close_day")), format!("It last ran shop.close_day. {unknown}"));
        assert_eq!(
            said(Some(DerivedTransactionStart::BeforeRequest), None),
            "Its transaction is older than what it ran last, so an earlier statement may have taken the lock."
        );
        assert_eq!(
            said(Some(DerivedTransactionStart::DuringRequest), Some("shop.close_day")),
            "It last ran shop.close_day. Its transaction began during what it ran last. Going by the two start times, \
             that most likely took the lock."
        );
        let kind = |began| words(began, Some("shop.close_day")).claims.first().map(|(kind, _)| *kind);
        let (before, during) = (DerivedTransactionStart::BeforeRequest, DerivedTransactionStart::DuringRequest);
        assert_eq!([Some(before), Some(during)].map(kind), [Some(DerivedClaimKind::Hypothesis); 2]);
        assert_eq!(kind(None), None, "it says only what isn't known");
    }
}
