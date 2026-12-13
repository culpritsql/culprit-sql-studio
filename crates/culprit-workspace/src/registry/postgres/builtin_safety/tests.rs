use super::*;
use culprit_model::plan::digest;
#[test]
fn only_the_exact_reader_policies_are_source_validated_and_neither_is_measured() {
    let recipes = crate::registry::postgres::recipes::declarations();
    let policies = recipes
        .iter()
        .filter_map(|recipe| match &recipe.admission {
            RecipeAdmission::BuiltinSafety(policy) => Some((recipe, policy)),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(policies.len(), BUILTIN_SAFETY_IDS.len());
    for (recipe, policy) in policies {
        assert!(recipe.is_valid());
        assert!(verify(policy).unwrap());
        assert!(BUILTIN_SAFETY_IDS.contains(&recipe.id.as_str()), "{}", recipe.id);
        assert!(verify_native(policy, 180006).is_ok());
        for version in [170009, 190000] {
            assert!(verify_native(policy, version).is_err());
        }
        for fault in ["template", "component", "budget", "selector", "version", "recipe"] {
            let mut changed = policy.as_ref().clone();
            match fault {
                "template" => changed.templates_sha256 = digest(b"not-the-reader"),
                "component" => changed.component.version.as_mut().unwrap().push_str("-foreign"),
                "budget" => changed.budget.max_queries += 1,
                "selector" => {
                    changed.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
                        culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWaitTasks,
                    ))
                }
                "version" => changed.version += 1,
                "recipe" => changed.recipe_id = "postgres.timescale-jobs".into(),
                _ => unreachable!(),
            }
            assert!(!verify(&changed).unwrap(), "{fault}");
        }
    }
    assert!(
        recipes
            .iter()
            .filter(|recipe| !BUILTIN_SAFETY_IDS.contains(&recipe.id.as_str()))
            .all(|recipe| matches!(recipe.admission, RecipeAdmission::Unqualified))
    );
}

fn is_pure_reexport_stub(source: &str) -> bool {
    let code = source
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("//") && !line.starts_with('#'))
        .collect::<Vec<_>>()
        .join(" ");
    let mut statements = code.split(';').map(str::trim).filter(|stmt| !stmt.is_empty()).peekable();
    if statements.peek().is_none() {
        return true;
    }
    statements.all(|stmt| {
        let rest = if let Some(after_pub) = stmt.strip_prefix("pub") {
            if let Some(after_vis) = after_pub.strip_prefix('(') {
                after_vis.split_once(')').map(|(_, tail)| tail.trim_start()).unwrap_or("")
            } else if after_pub.starts_with(char::is_whitespace) {
                after_pub.trim_start()
            } else {
                return false;
            }
        } else {
            stmt
        };
        rest.starts_with("use ") || rest.starts_with("mod ")
    })
}

#[test]
fn template_fingerprint_hashes_no_pure_reexport_stubs() {
    assert!(is_pure_reexport_stub(
        "//! Re-export stub.\npub(crate) use culprit_pgwire_host::read::{QueryRead, query};\n"
    ));
    assert!(!is_pure_reexport_stub("pub use foo::bar;\npub fn real() -> usize { 1 }\n"));

    let this_file = include_str!("../builtin_safety.rs");
    let start = this_file.find("fn template_fingerprint()").expect("template_fingerprint fn");
    let end = start + this_file[start..].find("pub fn verify(").expect("end of template_fingerprint");
    let body = &this_file[start..end];
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/registry/postgres");
    let mut checked = 0usize;
    for segment in body.split("include_str!(\"").skip(1) {
        let rel = segment.split('"').next().expect("closing quote");
        if !rel.ends_with(".rs") {
            continue;
        }
        let path = base.join(rel);
        let content = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        assert!(!is_pure_reexport_stub(&content), "template_fingerprint must not hash pure re-export stub `{rel}`");
        checked += 1;
    }
    assert!(checked > 20, "expected to validate hashed Rust sources, got {checked}");
}
