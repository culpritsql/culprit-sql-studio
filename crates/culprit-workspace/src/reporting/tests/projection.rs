//! A plug-in resolves a claim from an original literal. Sharing must never ask
//! the check to decide on a placeholder or copy its private SQL into a result.
use super::*;
use culprit_core::Finding;
use culprit_model::reports::digest::{DigestIndexCreate, DigestIndexDrop};
use culprit_model::{
    CheckId, FindingId, Fix, Severity, SuggestedSql,
    finding::{
        Actionability, Category, CheckInfo, Confidence, Finding as PortableFinding, Impact, QueryRef, Subject,
        SubjectKind, VerificationBasis,
    },
};
use std::sync::atomic::{AtomicUsize, Ordering};

const POLICY: &str = "example.order-policy";
const MARKER: &str = "literal-selector-741339";
const PRIVATE_FIX: &str = "fix-selector-728441";

#[derive(Default)]
struct LiteralPolicy {
    invocations: AtomicUsize,
}

impl Check for LiteralPolicy {
    fn info_in(&self, engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
        CheckInfo {
            id: CheckId::parse(POLICY).unwrap(),
            title: "Order policy".into(),
            category: Category::Queries,
            engines: engines.where_supported(|_| true),
            requires: vec![],
            description: "Controlled literal-dependent extension".into(),
        }
    }

    fn run_in(&self, snapshot: &Snapshot, _: EngineAccess, _: CheckPlans<'_>) -> Vec<Finding> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        let Some(query) = snapshot.queries().iter().find(|q| q.text.contains(MARKER)) else {
            return vec![];
        };
        let check = CheckId::parse(POLICY).unwrap();
        vec![Finding {
            base: PortableFinding {
                id: FindingId::new(&check, &query.id).unwrap(),
                check,
                category: Category::Queries,
                severity: Severity::High,
                actionability: Actionability::NeedsAttention,
                confidence: Confidence::High,
                title: "Order policy".into(),
                summary: "Review this statement.".into(),
                subject: Subject { kind: SubjectKind::Query, name: query.id.clone() },
                impact: Impact::default(),
                metrics: vec![],
                queries: vec![QueryRef { id: query.id.clone(), plan_node: None, note: None }],
                fix: Some(Fix {
                    summary: "Check the selected order.".into(),
                    sql: Some(SuggestedSql::user_statement(format!("SELECT '{PRIVATE_FIX}'"))),
                    cost: None,
                }),
                verify: vec!["Check the policy again.".into()],
                verification_basis: VerificationBasis::Rescan,
                caveats: vec![],
                last_seen: None,
                inactive: false,
                facts: Default::default(),
            },
        }]
    }
}

#[test]
fn digest_and_exports_preserve_literal_dependent_plugin_decisions_and_query_links() {
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let store = crate::store::Store::new(&paths);
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let path = home.path().join("input.json");
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    query.text = format!("SELECT * FROM shop.orders WHERE status = '{MARKER}'");
    let id = query.id.clone();
    std::fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();

    let check = Arc::new(LiteralPolicy::default());
    let checks: Vec<Arc<dyn Check>> = vec![check.clone()];
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let report = culprit_core::analysis::analyze_admitted(snapshot, &checks, &roster, owner).unwrap();
    let original = report.findings.iter().find(|finding| finding.check == POLICY).unwrap();
    let admitted = resolve_report(&report, &roster).unwrap();
    let expected = export::finding_detail_in(&admitted, original).unwrap();
    let options = export::ExportOptions::default();
    let markdown = export::finding_markdown_in(&admitted, original, &options).unwrap();
    let html = export::finding_html_in(&admitted, original, &options).unwrap();
    assert_eq!(check.invocations.load(Ordering::SeqCst), 1);

    let mut service = report_reader(&paths, &store, &roster, None);
    service.checks = &checks;
    let digest = service
        .digest(crate::DigestOptions { name: None, report: Some(&path), since: None, top: 200, top_queries: 200 })
        .unwrap();
    assert_eq!(check.invocations.load(Ordering::SeqCst), 2);
    let row = digest.top.iter().find(|item| item.check == POLICY).unwrap();
    assert_eq!(row.severity, original.severity);
    assert_eq!(row.actionability, original.actionability);
    let detail = row.detail.as_ref().unwrap();
    assert_eq!(serde_json::to_value(detail).unwrap(), serde_json::to_value(&expected).unwrap());
    assert!(detail.fix.as_ref().unwrap().sql.is_some());
    let query = digest.top_queries.iter().find(|query| query.id == id).unwrap();
    assert!(query.findings.contains(&row.id));
    assert!(digest.findings.iter().any(|finding| finding.id == row.id));
    for published in [markdown, html, serde_json::to_string(&digest).unwrap()] {
        assert!(!published.contains(MARKER), "{published}");
        assert!(!published.contains(PRIVATE_FIX), "{published}");
    }
}

#[test]
fn both_digest_inputs_publish_finding_stamps_after_releasing_the_key() {
    use culprit_model::SensitiveKind;

    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let secrets = digest_secrets(&paths);
    let (prior, _) = save(&paths, "2026-11-01T10:00:00Z", None);
    let (current, _) = save(&paths, "2026-11-01T11:00:00Z", None);
    let ingress = Arc::new(
        RedactionIngress::for_detached_digest(&paths.config, secrets.as_ref(), prior.parent().unwrap()).unwrap(),
    );
    let guard = Arc::downgrade(&ingress);
    let mut before = detached_digest_input(&prior);
    let mut after = detached_digest_input(&current);
    before.bind_redaction(Some(ingress.clone()));
    after.bind_redaction(Some(ingress));
    let before = fixture_source(before);
    let after = fixture_source(after);
    assert!(guard.upgrade().is_none(), "publication must retain no key");

    for report in [&before, &after] {
        let issued = report.snapshot.redaction_stamps.as_ref().unwrap().lookup();
        let digest = fixture_digest(report, None, 100, 5);
        let mut aliases = std::collections::BTreeSet::new();
        for finding in report.findings.iter().filter(|finding| finding.check == "duplicate-index") {
            let (check, raw) = crate::presentation::mask::finding_mask_input(finding).unwrap();
            let stamp = issued.token(SensitiveKind::NativeIdentity, raw).expect("stamp issued by analysis");
            let id = format!("{check}:{}", stamp.as_str());
            assert!(digest.findings.iter().any(|row| row.id == id));
            assert!(aliases.insert(id), "different indexes must remain distinguishable");
        }
        assert!(aliases.len() >= 2);
    }
}

#[test]
fn native_advice_appended_after_ranking_masks_identifiers_and_preserves_links() {
    let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    let (owner, roster) = fixture_scope(&snapshot);
    let source = culprit_core::analysis::analyze_admitted(snapshot, &[], roster, owner).unwrap();
    let admitted = resolve_report(&source, roster).unwrap();
    let view = digest_view(&admitted).unwrap();
    let (engine, plans) = scope(owner, roster);
    let mut digest = view.digest(None, 100, 5, engine, plans).unwrap();
    let selected = digest.findings.first().unwrap().id.clone();
    let unsafe_name = || format!("column = N'{MARKER}'");
    let sql = || Some(SuggestedSql::user_statement(format!("SELECT N'{PRIVATE_FIX}'")));
    let advice = digest.index_advice.as_mut().unwrap();
    advice.create.push(DigestIndexCreate {
        table: "shop.orders".into(),
        keys: vec!["tenant".into(), unsafe_name()],
        include: vec![unsafe_name()],
        source: "azure".into(),
        reason: String::new(),
        db_time_share: None,
        sql: sql(),
        finding: Some(selected.clone()),
    });
    advice.drop.push(DigestIndexDrop {
        kind: "azure".into(),
        table: "shop.orders".into(),
        index: unsafe_name(),
        keys: vec![unsafe_name()],
        other: Some(unsafe_name()),
        size_bytes: None,
        reason: String::new(),
        sql: sql(),
        finding: Some(selected),
    });
    let published = with_details_in(&admitted, &view, digest, None).unwrap();
    let advice = published.index_advice.as_ref().unwrap();
    let create = advice.create.last().unwrap();
    let drop = advice.drop.last().unwrap();
    assert_eq!(create.keys[0], "tenant");
    assert_eq!(create.finding.as_ref(), Some(&published.findings[0].id));
    assert_eq!(drop.finding, create.finding);
    let wire = serde_json::to_string(advice).unwrap();
    assert!(!wire.contains(MARKER));
    assert!(!wire.contains(PRIVATE_FIX));
}
