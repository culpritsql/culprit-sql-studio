//! The exact SQL builders used by bounded native profiles, evaluated at their declared limits.
//! Bind parameters carry resource identity and never enter a compiled template.
use super::{Flavor, acquire::deadlocks, member_expression, native};
use crate::{
    activity, instance,
    lock_capture::{self, SelectedLockFamily},
    metadata_locks,
    paged_capture::MysqlSnapshotKind,
    read_request::{ReadDeclaration, ReadKind},
    request_work,
};
use culprit_model::Result;

const GUARDED_ENGINES: [(Flavor, &str); 2] = [(Flavor::Mysql, "8.4.0"), (Flavor::Mariadb, "11.8.0-MariaDB")];

impl ReadDeclaration {
    pub fn guarded_templates(&self) -> Result<Vec<String>> {
        if !self.kind.profile(self.id) {
            return Err(crate::invalid());
        }
        let mut statements = vec![instance::connection_context_sql()];
        for (flavor, version) in GUARDED_ENGINES {
            self.add_native_templates(&mut statements, flavor, version)?;
        }
        Ok(statements)
    }

    fn add_native_templates(&self, statements: &mut Vec<String>, flavor: Flavor, version: &str) -> Result<()> {
        let member = member_expression(flavor, version);
        let mut push = |statement| statements.push(statement);
        match self.kind {
            ReadKind::DeadlockHistory => {
                push(instance::visibility_sql("NULL", false));
                push(deadlocks::LATEST_SQL.into());
                push(instance::SYSTEM_TIME_ZONE_SQL.into());
            }
            ReadKind::CurrentRequestWork => {
                push(instance::configuration_query(flavor, version).ok_or_else(crate::invalid)?.into());
                push(instance::process_started_sql(flavor).into());
                push(activity::consumers_query(true).into());
                push(request_work::statement_query());
                push(request_work::stage_query(flavor, version));
            }
            ReadKind::Activity
            | ReadKind::Blocking
            | ReadKind::MetadataLocks
            | ReadKind::Snapshot(MysqlSnapshotKind::Settings) => {
                push(instance::process_started_sql(flavor).into());
                push(instance::visibility_sql(member, false));
                if matches!(self.kind, ReadKind::Snapshot(_)) {
                    push(native::settings::query(flavor)?);
                    return Ok(());
                }
                push(instance::visibility_sql("NULL", false));
                push(activity::consumers_query(false).into());
                if matches!(self.kind, ReadKind::Activity) {
                    push(activity::instrumented_query(
                        self.budget.max_snapshot_rows.checked_add(1).ok_or_else(crate::invalid)?,
                    ));
                } else {
                    add_lock_templates(
                        &self.budget,
                        statements,
                        flavor,
                        version,
                        matches!(self.kind, ReadKind::MetadataLocks),
                    )?;
                }
            }
            _ => return Err(crate::invalid()),
        }
        Ok(())
    }
}

fn add_lock_templates(
    budget: &culprit_protocol::CollectionBudget,
    statements: &mut Vec<String>,
    flavor: Flavor,
    version: &str,
    tickets: bool,
) -> Result<()> {
    use native::activity::payload;
    let participants = budget.max_snapshot_rows as usize;
    let edges = super::capture::blocking::edge_limit(budget.max_snapshot_rows);
    let lookahead = participants + 1;
    statements.push(activity::selected_request_query(payload::COLUMNS, 2));
    statements.push(lock_capture::METADATA_INSTRUMENT_SQL.into());
    for family in [SelectedLockFamily::Data, SelectedLockFamily::Metadata] {
        statements.push(lock_capture::selected_lock_query(flavor, version, family, edges + 1)?);
    }
    if tickets {
        statements.push(metadata_locks::ticket_query(super::capture::blocking::ticket_limit(budget)));
        statements.push(activity::selected_participants_query(
            &payload::current_participant_columns(),
            participants,
            lookahead,
        )?);
    } else {
        statements.push(activity::selected_participants_query("NULL AS info", participants, lookahead)?);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::capture::recipes::read_declarations;

    #[test]
    fn guarded_lock_templates_budget_the_root_separately_and_use_the_correct_projection() {
        for declaration in
            read_declarations().into_iter().filter(|d| matches!(d.kind, ReadKind::Blocking | ReadKind::MetadataLocks))
        {
            let templates = declaration.guarded_templates().unwrap();
            let cap = declaration.budget.max_snapshot_rows as usize;
            let expected =
                lock_capture::selected_lock_query(Flavor::Mysql, "8.4.0", SelectedLockFamily::Data, cap).unwrap();
            assert!(templates.contains(&expected));
            let ordinary = activity::selected_participants_query("NULL AS info", cap, cap + 1).unwrap();
            let metadata = activity::selected_participants_query(
                &native::activity::payload::current_participant_columns(),
                cap,
                cap + 1,
            )
            .unwrap();
            let tickets = matches!(declaration.kind, ReadKind::MetadataLocks);
            assert_eq!(templates.contains(&ordinary), !tickets);
            assert_eq!(templates.contains(&metadata), tickets);
        }
    }
}
