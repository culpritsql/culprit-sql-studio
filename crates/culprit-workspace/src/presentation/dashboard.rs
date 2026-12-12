//! One dashboard projection for CLI and agent readers.
use super::mask::{IdentityMasker, is_timestamp_scan_id, mask_finding_id, mask_finding_id_str};
use culprit_core::{Dashboard, Finding, ItemKind, ResolvedEngine, Result, TileKey};
use culprit_model::{SensitiveKind, disclosure::SqlDisclosure};
use std::collections::BTreeMap;

fn mask_optional_text(text: &mut Option<String>, policy: SqlDisclosure) {
    if let Some(value) = text {
        *value = policy.opaque(value).into();
    }
}

pub fn project(
    dashboard: &mut Dashboard,
    engine: ResolvedEngine,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
    findings: Option<&[Finding]>,
) -> Result<()> {
    if policy.allows_original() {
        return Ok(());
    }
    let known: BTreeMap<String, String> = findings
        .into_iter()
        .flatten()
        .map(|f| (f.id.to_string(), mask_finding_id(f, policy, masker).to_string()))
        .collect();
    let known_ref = (!known.is_empty()).then_some(&known);
    dashboard.product = super::disclosure::sanitize_product_label(&dashboard.product, engine);
    dashboard.database = masker.mask_if(policy, SensitiveKind::DatabaseName, &dashboard.database);
    if !is_timestamp_scan_id(&dashboard.report_id) {
        dashboard.report_id = masker.mask(SensitiveKind::ScanId, &dashboard.report_id);
    }
    mask_optional_text(&mut dashboard.coverage, policy);
    dashboard.headline = policy.opaque(&dashboard.headline).into();
    for tile in &mut dashboard.tiles {
        tile.takeaway = policy.opaque(&tile.takeaway).into();
        mask_optional_text(&mut tile.detail, policy);
        // The statistics tile copies SQL from a finding or a capability action. Neither carries grammar proof.
        tile.fix_sql = if tile.key == TileKey::Statistics {
            None
        } else {
            tile.fix_sql.as_ref().map(|sql| policy.redact_suggested(sql)).transpose()?
        };
        for item in &mut tile.items {
            item.label = policy.opaque(&item.label).into();
            mask_optional_text(&mut item.value, policy);
            if let Some(finding_id) = &mut item.finding_id {
                *finding_id = mask_finding_id_str(finding_id, policy, masker, known_ref);
            }
            match item.kind {
                ItemKind::Finding => {
                    item.id = mask_finding_id_str(&item.id, policy, masker, known_ref);
                }
                ItemKind::Session => {
                    item.id = masker.mask(SensitiveKind::SessionId, &item.id);
                }
                ItemKind::IndexAdd | ItemKind::IndexCleanup | ItemKind::Deadlock => {
                    item.id = masker.mask(SensitiveKind::NativeIdentity, &item.id);
                }
                ItemKind::Query
                | ItemKind::Wait
                | ItemKind::Signal
                | ItemKind::Rule
                | ItemKind::PlanChange
                | ItemKind::Capability => {}
            }
        }
        for metric in &mut tile.metrics {
            metric.label = policy.opaque(&metric.label).into();
            metric.text = policy.opaque(&metric.text).into();
        }
    }
    Ok(())
}
