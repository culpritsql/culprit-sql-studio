//! Present established lock evidence separately from advice about observing a statement's next wait.

use culprit_model::{
    Profile, ServerInfo,
    catalog::Setting,
    format, t,
    workload::{QueryStat, Workload},
};

use crate::{evidence::LockAdvice, workload_finding::runs_of};

/// The native ticket source supplies its own candidate wording. A ticket is not a proved queue edge.
pub trait MetadataTicket {
    fn summary(count: u32) -> String;
    fn explanation(&self) -> culprit_model::reports::blocking_explanations::BlockingExplanation;
}

pub struct LockHolder {
    pub lead: String,
    pub sql: Option<culprit_model::AdviceSql>,
}

pub type CaptureWords = fn(&ServerInfo, &[Setting], Option<f64>, &Profile) -> LockHolder;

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
