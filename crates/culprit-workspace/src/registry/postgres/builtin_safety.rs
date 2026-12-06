//! Validated built-in safety for existing native metadata readers, not measured CPU or cost receipts.
use culprit_core::{Result, telemetry::*};

#[cfg(test)]
pub(crate) const BUILTIN_SAFETY_IDS: &[&str] = &[
    "postgres.activity",
    "postgres.blocking",
    "postgres.current-request-work",
    "postgres.maintenance-progress",
    "postgres.readable-secondary-recovery",
    "postgres.settings",
    "postgres.statement-counters",
    "postgres.transaction-metadata",
];

pub(crate) fn policy(
    recipe_id: &str,
    recipe_version: u32,
    selector: RecipeSelector,
    budget: &CollectionBudget,
) -> Option<BuiltinRecipeSafety> {
    let purpose = match (recipe_id, &selector) {
        ("postgres.activity", RecipeSelector::Collection(TelemetryCollection::Activity)) => RecipePurpose::Baseline,
        ("postgres.settings", RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Settings))) => {
            RecipePurpose::Baseline
        }
        (
            "postgres.statement-counters",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::StatementCounters)),
        ) => RecipePurpose::Baseline,
        ("postgres.blocking", RecipeSelector::Focused(FocusedRecipeKind::Blocking))
        | (
            "postgres.readable-secondary-recovery",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::ReadableSecondaryRecovery)),
        )
        | (
            "postgres.transaction-metadata",
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Postgres(
                PostgresDataset::TransactionMetadata,
            ))),
        )
        | ("postgres.maintenance-progress", RecipeSelector::Focused(FocusedRecipeKind::MaintenanceProgress))
        | ("postgres.current-request-work", RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork)) => {
            RecipePurpose::Investigation
        }
        _ => return None,
    };
    Some(BuiltinRecipeSafety {
        id: format!("{recipe_id}.native-18-safety"),
        version: 1,
        recipe_id: recipe_id.into(),
        recipe_version,
        purpose,
        selector,
        component: culprit_postgres_provider::component_version(),
        templates_sha256: template_fingerprint(),
        budget: budget.clone(),
    })
}
fn template_fingerprint() -> String {
    let sources = [
        include_str!("../../../../engines/postgres/provider/src/capture.rs"),
        include_str!("../../../../engines/postgres/provider/src/telemetry/paged.rs"),
        include_str!("../../../../engines/postgres/provider/src/telemetry/page_rows.rs"),
        include_str!("../../../../engines/postgres/provider/src/telemetry/focused.rs"),
        include_str!("../../../../engines/postgres/provider/src/progress/frozen.rs"),
        include_str!("../../../../engines/postgres/provider/Cargo.toml"),
        include_str!("../../../../../Cargo.lock"),
        include_str!("builtin_safety.rs"),
        include_str!("../../../../engines/postgres/provider/src/native/mod.rs"),
        include_str!("../../../../engines/postgres/provider/src/native/activity.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/backend_activity.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/relation_locks.rs"),
        include_str!("../../../../engines/postgres/provider/src/telemetry/activity/reader.rs"),
        include_str!("../../../../engines/postgres-family/knowledge/src/activity_point.rs"),
        include_str!("../../../../engines/postgres-family/knowledge/src/family_member.rs"),
        include_str!("../../../../engines/postgres-family/knowledge/src/read_sql/mod.rs"),
        include_str!("../../../../culprit-core/src/telemetry/family_activity.rs"),
        include_str!("../../../../engines/postgres/provider/src/native/activity/transaction_metadata.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/transaction_metadata.rs"),
        include_str!("../../../../engines/postgres/provider/src/native/activity/blocking.rs"),
        include_str!("../../../../engines/postgres/provider/src/native/activity/blocking/relation_locks.rs"),
        include_str!("../../../../culprit-core/src/blocking/native_lock.rs"),
        include_str!("../../../../culprit-protocol/src/activity/blocking.rs"),
        include_str!("../../../../engines/postgres/provider/src/native/local_context.rs"),
        include_str!("../../../../engines/postgres/provider/src/native/metadata.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/instance.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/probe.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/row_helpers.rs"),
        include_str!("../../../../engines/postgres/provider/src/read.rs"),
        include_str!("../../../../culprit-pgwire-host/src/read.rs"),
        include_str!("../../../../culprit-pgwire-host/src/read/application.rs"),
        include_str!("../../../../culprit-pgwire-host/src/read/owned.rs"),
        include_str!("../../../../culprit-pgwire-host/src/read/response.rs"),
        include_str!("../../../../culprit-pgwire-host/src/rows.rs"),
        include_str!("../../../../culprit-pgwire/src/transport.rs"),
        include_str!("../../../../engines/postgres-family/knowledge/src/read_sql/activity.rs"),
        include_str!("../../../../engines/postgres-family/knowledge/src/read_sql/statements.rs"),
        include_str!("../../../../engines/postgres-family/knowledge/src/statements.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/statements.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/statements/workload.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/statements/recorded.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/retention.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/retention/read.rs"),
        include_str!("../../../../culprit-pgwire/src/rows.rs"),
        include_str!("../../../../engines/postgres-family/knowledge/src/read_sql/settings.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/settings.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/settings/cohort.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/catalog_scan.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/scan_counters.rs"),
        include_str!("telemetry.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/paged_capture.rs"),
        include_str!("recipes.rs"),
        include_str!("../../../../engines/postgres/provider/src/telemetry/settings_profile.rs"),
        include_str!("../../../../engines/postgres/provider/src/telemetry/statement_profile.rs"),
        include_str!("../../../../culprit-core/src/telemetry/statement_counters.rs"),
        include_str!("../../../../engines/postgres/provider/src/telemetry/snapshot_io.rs"),
        include_str!("../../../../engines/postgres/provider/src/native/settings.rs"),
        include_str!("../../../../culprit-core/src/read_adapter/snapshot.rs"),
        include_str!("../../../../culprit-core/src/read_adapter/profile.rs"),
        include_str!("../../../../culprit-core/src/telemetry/snapshot_acquisition.rs"),
        include_str!("../../../../culprit-core/src/telemetry/settings.rs"),
        include_str!("../../../../culprit-core/src/telemetry/settings/context.rs"),
        include_str!("../../../../culprit-core/src/telemetry/settings/mysql.rs"),
        include_str!("../../../../culprit-core/src/telemetry/observation.rs"),
        include_str!("../../../../culprit-core/src/telemetry/source_partition.rs"),
        include_str!("../../../../culprit-core/src/telemetry/native_read_context.rs"),
        include_str!("telemetry/activity.rs"),
        include_str!("telemetry/blocking.rs"),
        include_str!("../../../../engines/postgres/provider/src/native/activity/blocking/capture.rs"),
        include_str!("telemetry/readable_secondary_recovery.rs"),
        include_str!("../../../../engines/postgres/provider/src/native/readable_secondary_recovery/acquire.rs"),
        include_str!("telemetry/transaction_metadata.rs"),
        include_str!("../../../../engines/postgres/provider/src/native/transaction_metadata.rs"),
        include_str!("../../../../engines/postgres/provider/src/progress.rs"),
        include_str!("telemetry/progress.rs"),
        include_str!("../../../../engines/postgres/provider/src/progress/index.rs"),
        include_str!("../../../../engines/postgres/provider/src/progress/reader.rs"),
        include_str!("../../../../engines/postgres/provider/src/progress/copy.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/request_work/copy.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/request_work/progress.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/request_work/acquisition.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/maintenance_progress.rs"),
        include_str!("../../../../engines/postgres-family/knowledge/src/maintenance_progress.rs"),
        include_str!("../../../../culprit-protocol/src/request_work.rs"),
        include_str!("../../../../culprit-core/src/telemetry/maintenance_progress/postgres/wait.rs"),
        include_str!("../../../../engines/postgres/provider/src/native/readable_secondary_recovery.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/secondary_recovery.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/secondary_recovery/sql.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/secondary_recovery/point.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/secondary_recovery/delta.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/secondary_recovery/decode.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/secondary_recovery/locks.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/replication.rs"),
        include_str!("../../../../engines/postgres/knowledge/src/operational.rs"),
        include_str!("../../../../culprit-core/src/telemetry/readable_secondary_recovery.rs"),
        include_str!("../../../../culprit-core/src/telemetry/readable_secondary_recovery/postgres.rs"),
        include_str!("../../../../culprit-core/src/telemetry/identity.rs"),
    ];
    // Length separators distinguish concatenations. This is the compiled source/reader policy identity;
    // native major-version availability is checked independently before every population query.
    let mut bytes = Vec::new();
    for source in sources {
        bytes.extend_from_slice(&(source.len() as u64).to_le_bytes());
        bytes.extend_from_slice(source.as_bytes());
    }
    digest(&bytes)
}
pub fn verify(policy: &BuiltinRecipeSafety) -> Result<bool> {
    Ok(super::recipes::declarations().iter().any(|recipe| {
        policy.matches_recipe(recipe)
            && matches!(&recipe.admission, RecipeAdmission::BuiltinSafety(selected) if selected.as_ref() == policy)
    }))
}
pub(crate) fn validated_major(policy: &BuiltinRecipeSafety) -> Result<u32> {
    const TESTED_MAJOR: u32 = 18;
    verify(policy)?.then_some(TESTED_MAJOR).ok_or_else(|| CollectionStop::SourceChanged.error())
}
#[cfg(test)]
pub(crate) fn verify_native(policy: &BuiltinRecipeSafety, version: u32) -> Result<()> {
    if validated_major(policy)? != version / 10_000 {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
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
                            culprit_core::telemetry::MssqlFocusedRecipeKind::PageWaitTasks,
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

        let this_file = include_str!("builtin_safety.rs");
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
}
