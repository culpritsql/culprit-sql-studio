//! Constraint evidence uses native flags and shares the foreign-key relation with catalog capture.
use crate::catalog::relational_projection::MssqlConstraintIssueFields;
use crate::{
    row::{boolean, integer, invalid_data, text},
    session::{SqlServerSession, rows},
};
use culprit_model::{
    Result,
    catalog::{ConstraintIssue, ConstraintKind},
};
pub async fn read<R: SqlServerSession>(reader: &mut R) -> Result<Vec<ConstraintIssue>> {
    let sql = format!(
        "{} UNION ALL {} OPTION(MAXDOP 1)",
        crate::catalog::sql::foreign_key_relation_issues(),
        crate::catalog::sql::check_constraint_relation_issues()
    );
    rows(reader, &sql)
        .await?
        .iter()
        .map(|row| {
            Ok(MssqlConstraintIssueFields {
                schema: text(row, "schema_name")?,
                table: text(row, "table_name")?,
                name: text(row, "name")?,
                kind: match integer(row, "kind")? {
                    0 => ConstraintKind::ForeignKey,
                    1 => ConstraintKind::Check,
                    _ => return Err(invalid_data()),
                },
                disabled: boolean(row, "disabled")?,
            }
            .into_constraint_issue())
        })
        .collect()
}
