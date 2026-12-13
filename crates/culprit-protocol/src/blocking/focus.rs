//! A retained blocking cause needs one qualified native root. The chain summary describes
//! all waiters and cannot identify the object or wait of the original request.

use super::{BlockNode, Blocking, BlockingChain, HeadKind};
use crate::{
    ActivitySnapshotDescription, NativeReadContext,
    activity::{ActivityBlockingFocusResult, ActivityPoint, LockWait},
    derived_diagnosis::explanation::IncidentExplanation,
};
use culprit_model::{
    ActivityKey, Profile,
    i18n::{Message, MessageValue},
    message,
};

pub struct FocusedRoot<'a, L> {
    chain: &'a BlockingChain<L>,
    head: &'a ActivityKey,
    direct: Option<&'a BlockNode<L>>,
}

impl<L> Blocking<L> {
    /// A later request ending does not invalidate the earlier native point. The result
    /// describes that point only and does not authorize an action on a current request.
    pub fn focused_root<S>(
        &self,
        context: &NativeReadContext,
        snapshot: &ActivitySnapshotDescription,
        result: &ActivityBlockingFocusResult<ActivityPoint<S, L>>,
        read_complete: bool,
    ) -> Option<FocusedRoot<'_, L>> {
        if !read_complete || !result.has_visible_point(context, snapshot) {
            return None;
        }
        let victim = &result.focus.original.key;
        let mut chains = self.chains.iter().filter(|chain| chain.tree.contains_request(victim));
        let chain = chains.next()?;
        if chains.next().is_some() {
            return None;
        }
        let head = chain.tree.activity_key()?;
        let direct = chain.tree.children.iter().find(|child| child.activity_key() == Some(victim));
        Some(FocusedRoot { chain, head, direct })
    }
}

impl<L> BlockNode<L> {
    fn activity_key(&self) -> Option<&ActivityKey> {
        self.context.as_ref()?.activity_key.as_ref()
    }

    fn contains_request(&self, request: &ActivityKey) -> bool {
        self.activity_key() == Some(request) || self.children.iter().any(|child| child.contains_request(request))
    }
}

impl<'a, L> FocusedRoot<'a, L> {
    /// Only a direct edge can support engine-specific advice about a lock held by this root.
    pub fn direct_lock(&self) -> Option<(&'a ActivityKey, &'a str, &'a LockWait<L>)> {
        let waiter = self.direct?;
        Some((self.head, waiter.context.as_ref()?.wait.as_deref()?, waiter.lock.as_ref()?))
    }

    pub fn explain_idle<S: 'a, Q>(
        &self,
        mut rows: impl Iterator<Item = &'a ActivityPoint<S, L>>,
        profile: &Profile,
        explanation: &mut IncidentExplanation<Q>,
    ) {
        let open = match self.chain.head_kind {
            HeadKind::IdleInTransaction => true,
            HeadKind::Running | HeadKind::Unknown => false,
            // A provider can report an open transaction count without measuring its age.
            HeadKind::Idle => {
                rows.any(|row| &row.key == self.head && row.idle && row.open_transactions.is_some_and(|n| n > 0))
            }
        };
        if open {
            explain_idle_transaction(self.chain, profile, explanation)
        }
    }
}

fn explain_idle_transaction<L, Q>(
    chain: &BlockingChain<L>,
    profile: &Profile,
    explanation: &mut IncidentExplanation<Q>,
) {
    let (has_age, duration) = match chain.transaction_ms.filter(|ms| ms.is_finite() && *ms >= 0.0) {
        Some(ms) => ("yes", MessageValue::Duration(ms)),
        None => ("no", MessageValue::Text(String::new())),
    };
    explanation.victim_summary = Some(message!(
        "view.blocking.synthesis.idle_transaction.victim",
        head = chain.head.as_str(),
        has_age = MessageValue::keyword(has_age),
        duration = duration
    ));
    explanation.append_mechanism_message(message!(
        "view.blocking.synthesis.idle_transaction.mechanism",
        head = chain.head.as_str(),
        n = chain.waiters,
        count = MessageValue::Digits(chain.waiters.to_string())
    ));
    explanation.append_action_message(Message::paragraph(vec![
        message!("view.blocking.synthesis.idle_transaction.action", head = chain.head.as_str()),
        profile.reporting.idle_in_transaction_prevention_advice.to_message(),
    ]));
}
