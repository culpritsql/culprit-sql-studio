//! Generate the actions supported by the diagnosed pattern and the owner's policy.

use super::super::{DeadlockFix, DeadlockFixKind, DeadlockFixMessages, DeadlockPolicy};
use super::Cause;
use crate::{
    AdvicePart, AdviceSql, catalog_key,
    i18n::{Message, MessageValue},
};

impl DeadlockFixKind {
    fn advice(self, title: Message, detail: Message, sql: Option<AdviceSql>) -> DeadlockFix {
        DeadlockFix {
            title: title.render(),
            detail: detail.render(),
            sql,
            finding: self.related_finding().map(str::to_owned),
            kind: Some(self),
            messages: DeadlockFixMessages { title: Some(title), detail: Some(detail) },
        }
    }
}

impl Cause<'_> {
    pub(in crate::plan::deadlock) fn fixes(
        self,
        policy: &DeadlockPolicy,
        database: Option<AdvicePart>,
        tables: MessageValue,
    ) -> Vec<DeadlockFix> {
        use DeadlockFixKind as Fix;
        let mut fixes = match self {
            Self::KeyLookup { secondary, .. } if policy.key_lookup_avoided_by_row_versions => {
                vec![skip_lookup(secondary), rcsi(policy, database)]
            }
            Self::KeyLookup { .. } => vec![Fix::PrimaryKey.advice(
                Message::catalog(catalog_key!("core.deadlock.fix.primary_key.title"), &[]),
                Message::catalog(catalog_key!("core.deadlock.fix.primary_key.detail"), &[]),
                None,
            )],
            Self::LockConversion => vec![Fix::WriteLock.advice(
                Message::catalog(catalog_key!("core.deadlock.fix.write_lock.title"), &[]),
                Message::catalog(catalog_key!("core.deadlock.fix.write_lock.detail"), &[]),
                policy.write_lock_hint_sql.map(AdviceSql::from_fragment),
            )],
            Self::OppositeOrder | Self::Cycle => vec![
                Fix::SameOrder.advice(
                    Message::catalog(catalog_key!("core.deadlock.fix.same_order.title"), &[]),
                    Message::catalog(catalog_key!("core.deadlock.fix.same_order.detail"), &[("tables", tables)]),
                    None,
                ),
                Fix::ShortTransactions.advice(
                    Message::catalog(catalog_key!("core.deadlock.fix.short_transactions.title"), &[]),
                    Message::catalog(catalog_key!("core.deadlock.fix.short_transactions.detail"), &[]),
                    None,
                ),
            ],
            Self::LockEscalation => vec![Fix::FewerRows.advice(
                Message::catalog(catalog_key!("core.deadlock.fix.fewer_rows.title"), &[]),
                Message::catalog(catalog_key!("core.deadlock.fix.fewer_rows.detail"), &[]),
                None,
            )],
            Self::Parallelism => {
                return vec![Fix::ParallelPlan.advice(
                    Message::catalog(catalog_key!("core.deadlock.fix.parallel_plan.title"), &[]),
                    Message::catalog(catalog_key!("core.deadlock.fix.parallel_plan.detail"), &[]),
                    None,
                )];
            }
        };
        if let Some(detail) = &policy.retry_detail {
            fixes.push(Fix::Retry.advice(
                Message::catalog(catalog_key!("core.deadlock.fix.retry.title"), &[]),
                detail.clone(),
                None,
            ));
        }
        fixes
    }
}

fn skip_lookup(secondary: Option<&str>) -> DeadlockFix {
    let detail = match secondary {
        Some(index) => Message::catalog(
            catalog_key!("core.deadlock.fix.skip_lookup.detail"),
            &[("index", MessageValue::Text(index.to_owned()))],
        ),
        None => Message::catalog(catalog_key!("core.deadlock.fix.skip_lookup.detail_unnamed"), &[]),
    };
    DeadlockFixKind::SkipLookup.advice(
        Message::catalog(catalog_key!("core.deadlock.fix.skip_lookup.title"), &[]),
        detail,
        None,
    )
}

fn rcsi(policy: &DeadlockPolicy, database: Option<AdvicePart>) -> DeadlockFix {
    let sql = database.zip(policy.rcsi_sql).map(|(db, (prefix, suffix))| {
        AdviceSql::from_parts(vec![AdvicePart::fragment(prefix), db, AdvicePart::fragment(suffix)])
    });
    DeadlockFixKind::ReadCommittedSnapshot.advice(
        Message::catalog(catalog_key!("core.deadlock.fix.rcsi.title"), &[]),
        Message::catalog(catalog_key!("core.deadlock.fix.rcsi.detail"), &[]),
        sql,
    )
}
