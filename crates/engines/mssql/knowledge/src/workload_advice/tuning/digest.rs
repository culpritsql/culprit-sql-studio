//! Link Azure index recommendations to the final actionable findings from this scan.
//! A native script cannot restore SQL withheld from a finding.

use super::{DECLARATION, IndexAction, TuningAdvice, create_index_subject_key, drop_index_subject_key};
use culprit_model::{
    FindingId,
    catalog::IndexStat,
    finding::Finding,
    format,
    reports::digest::{DigestIndexCreate, DigestIndexDrop},
    t,
};

impl TuningAdvice {
    pub fn digest_indexes<'a, Facts: 'a>(
        &self,
        indexes: &[IndexStat],
        findings: impl Iterator<Item = &'a Finding<Facts>> + Clone,
    ) -> (Vec<DigestIndexCreate>, Vec<DigestIndexDrop>) {
        let retained = |subject: String| {
            let id = FindingId::new(&DECLARATION.id, &subject).ok()?;
            findings.clone().find(|finding| finding.id == id && finding.is_actionable())
        };
        let mut create = Vec::new();
        let mut drop = Vec::new();
        for recommendation in &self.recommendations {
            let Some((action, index)) = recommendation.index_action() else { continue };
            let table = format!("{}.{}", index.schema, index.table);
            let score = recommendation
                .score
                .map(|score| t!("view.digest.azure_score", score = format::digits(format!("{score:.0}"))))
                .unwrap_or_default();
            match action {
                IndexAction::Create => {
                    let Some(finding) = retained(create_index_subject_key(&table, &index.columns)) else { continue };
                    create.push(DigestIndexCreate {
                        table,
                        keys: index.columns.clone(),
                        include: index.include.clone(),
                        source: "azure".into(),
                        reason: t!("view.digest.azure_create", score = &score),
                        db_time_share: None,
                        sql: finding.fix.as_ref().and_then(|fix| fix.sql.clone()),
                        finding: Some(finding.id.to_string()),
                    });
                }
                IndexAction::Drop => {
                    let Some(name) = &index.name else { continue };
                    let Some(finding) = retained(drop_index_subject_key(&table, name)) else { continue };
                    let existing = indexes.iter().find(|row| {
                        row.schema.eq_ignore_ascii_case(&index.schema)
                            && row.table.eq_ignore_ascii_case(&index.table)
                            && row.name.eq_ignore_ascii_case(name)
                    });
                    drop.push(DigestIndexDrop {
                        kind: "azure".into(),
                        table,
                        index: name.clone(),
                        keys: existing
                            .map(|row| row.key_names().into_iter().map(String::from).collect())
                            .unwrap_or_default(),
                        other: None,
                        size_bytes: existing.and_then(|row| row.size_bytes),
                        reason: t!("view.digest.azure_drop", score = &score),
                        sql: finding.fix.as_ref().and_then(|fix| fix.sql.clone()),
                        finding: Some(finding.id.to_string()),
                    });
                }
            }
        }
        (create, drop)
    }
}
