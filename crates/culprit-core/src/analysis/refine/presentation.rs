//! Core fixture tests for portable presentation refinement rules in `culprit_checks::refine::presentation`.

use super::{Finding, PolicyRule, RefineFixture};
use crate::SnapshotDraft as Snapshot;
use culprit_checks::refine::RefinePolicy;
use culprit_checks::refine::presentation::Policy;

#[allow(non_snake_case)]
fn Rule(policy: Policy) -> PolicyRule {
    PolicyRule(RefinePolicy::Presentation(policy))
}

pub(super) fn caveats_repeat_nothing(s: &Snapshot, findings: &mut Vec<Finding>) {
    Rule(Policy::Caveats).refine_fixture(s, findings);
}

#[cfg(test)]
mod tests {
    use super::{Finding, Policy, RefineFixture, Rule};
    use crate::SnapshotDraft as Snapshot;
    fn policy_fields(f: &Finding) -> serde_json::Value {
        let mut value = serde_json::to_value(f).unwrap();
        for key in ["title", "summary", "caveats", "verify"] {
            value.as_object_mut().unwrap().remove(key);
        }
        value["impact"].as_object_mut().unwrap().remove("label");
        if let Some(fix) = value["fix"].as_object_mut() {
            fix.remove("summary");
        }
        value
    }
    #[test]
    fn presentation_changes_neither_analysis_state_nor_fix_sql() {
        let s: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        let mut f = {
            let snapshot = s.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings
        .remove(0);
        let prefix = format!("[{}].[dbo].[orders]", s.server.database);
        f.summary = format!("{prefix} is measured.");
        f.caveats = vec!["A repeated complete message.".into(), "Another caveat.".into()];
        if let Some(fix) = &mut f.fix {
            fix.summary = "A repeated complete message.".into();
            fix.sql = Some(format!("SELECT * FROM {prefix}"));
        }
        let before = policy_fields(&f);
        let mut findings = vec![f];
        for policy in [Policy::AbsoluteCost, Policy::Names, Policy::Caveats] {
            Rule(policy).refine_fixture(&s, &mut findings);
            assert_eq!(before, policy_fields(&findings[0]));
        }
        assert!(!findings[0].summary.contains(&format!("[{}]", s.server.database)));
        assert_eq!(findings[0].caveats, ["Another caveat."]);
    }
}
