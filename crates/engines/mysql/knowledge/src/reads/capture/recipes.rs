//! What a host registers for MySQL and MariaDB, and what the statements of several reads have in common.
use super::profile::Approved;
use crate::{
    activity::consumers_query,
    grants::SHOW_GRANTS_SQL,
    instance,
    read_request::ReadDeclaration,
    reads::{DECLARED, Flavor, member_expression, server_lists},
};
use culprit_model::Result;
use culprit_protocol::{
    CollectionBudget,
    recipes::{DeclaredReads, rights_among},
};

pub mod rights;
#[cfg(test)]
mod tests;

/// Why no schedule sends a read yet.
pub(crate) const NOT_MEASURED: &str =
    "Nobody has measured what it costs on a busy server. An operator can approve and schedule it.";
pub(crate) const ONLY_A_SCAN: &str = "Only a scan compares the schema.";

/// The server that a read meets. Its product and release choose the text of some statements.
#[derive(Clone, Copy)]
pub struct Server<'a> {
    pub flavor: Flavor,
    pub version: &'a str,
}

impl Server<'_> {
    pub(crate) fn started(&self) -> String {
        instance::process_started_sql(self.flavor)
    }

    /// Which server it is, beside its start.
    pub(crate) fn started_member(&self) -> String {
        instance::started_member_sql(self.flavor, self.member())
    }

    pub(crate) fn member(&self) -> &'static str {
        member_expression(self.flavor, self.version)
    }

    /// A MariaDB release without a server UID has no statement that names the instance.
    pub(crate) fn configuration(&self) -> Option<String> {
        instance::configuration_query(self.flavor, self.version).map(Into::into)
    }

    /// Which server it is and when it started. Without a statement that names it, the read ends there.
    pub(crate) fn identity(&self) -> Vec<String> {
        let platform = Some(instance::PLATFORM_SQL.to_owned());
        platform.into_iter().chain(self.configuration()).chain([self.started()]).collect()
    }
}

/// One row more than the read keeps shows that there are others.
pub(crate) fn rows_and_sentinel(limit: fn(&CollectionBudget) -> CollectionBudget) -> Result<u32> {
    limit(&CollectionBudget::upper_limits()).max_snapshot_rows.checked_add(1).ok_or_else(crate::invalid)
}

/// The member is unknown while the Performance Schema is off, because its clock is missing.
pub(crate) fn instrumented_context(server: Server<'_>) -> Vec<String> {
    vec![
        instance::connection_context_sql(),
        server.started_member(),
        SHOW_GRANTS_SQL.into(),
        consumers_query(false).into(),
    ]
}

impl ReadDeclaration {
    /// Everything that the read can send to any release that the statements are written for.
    pub fn every_statement(&self) -> Result<Vec<String>> {
        let sent = Approved::EVERY
            .known()
            .map(|release| (self.statements)(Server { flavor: release.flavor, version: &release.first_version }));
        Ok(sent.collect::<Result<Vec<_>>>()?.concat())
    }

    /// Whether the built-in safety policy covers this read on some release.
    pub fn is_guarded(&self) -> bool {
        !self.approved.is_empty()
    }

    /// What the built-in safety policy signs: the statements for each approved release that is known, also in the form that
    /// they have while the server refuses its own lists.
    pub fn guarded_templates(&self) -> Result<Vec<String>> {
        if !self.is_guarded() {
            return Err(crate::invalid());
        }
        let mut templates = Vec::new();
        for release in self.approved.known() {
            let server = Server { flavor: release.flavor, version: &release.first_version };
            let mut statements = (self.statements)(server)?;
            if server_lists::may_be_refused(server.flavor, server.version) {
                statements.extend(statements.clone().iter().filter_map(|sql| server_lists::instead_of(sql)));
            }
            for statement in statements {
                if !templates.contains(&statement) {
                    templates.push(statement);
                }
            }
        }
        Ok(templates)
    }
}

/// What a host registers for MySQL and MariaDB.
pub const DECLARED_READS: DeclaredReads = DeclaredReads {
    sources: crate::reads::sources::ALL,
    rights: |recipe| rights_among(DECLARED.iter().map(|read| (read.id, read.rights)), recipe),
    questions: crate::questions::QUESTIONS,
};
