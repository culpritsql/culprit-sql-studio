//! Keep a displayed connection bound to the row that supplied its identity.
//! No lock is held while a person answers a prompt or a candidate edit is validated.
use super::{
    ConnectionEdit, ConnectionInfo, ConnectionRemoval, Connections, EstablishedTarget, Store, StoredConnection, store,
    with_password_cleanup_warning,
};
use culprit_model::{
    Secret,
    error::{Error, Result},
    t,
};

pub struct SelectedConnection<'a> {
    connections: &'a Connections<'a>,
    name: &'a str,
    stored: StoredConnection,
}

impl Connections<'_> {
    pub(super) fn named<'a>(&'a self, name: &'a str) -> Result<SelectedConnection<'a>> {
        Ok(SelectedConnection { connections: self, name, stored: self.store.get(name)? })
    }

    /// Check the identity displayed by the caller before admitting a saved edit, even for an orphaned engine.
    pub fn displayed<'a>(&'a self, name: &'a str, preference_scope: &str) -> Result<SelectedConnection<'a>> {
        let selection = self.named(name)?;
        selection.stored.require_scope(preference_scope)?;
        Ok(selection)
    }

    /// A caller prompting by alias must keep this receipt across the wait for input.
    pub fn password_prompt<'a>(&'a self, name: &'a str) -> Result<PasswordPrompt<'a>> {
        self.named(name)?.password_prompt()
    }
}

impl<'a> SelectedConnection<'a> {
    pub fn info(&self) -> Result<ConnectionInfo> {
        self.connections.info(self.name, &self.stored)
    }

    pub fn password_prompt(self) -> Result<PasswordPrompt<'a>> {
        let target = self.connections.establish_target(&self.stored.engine, &self.stored.auth)?;
        if !self.stored.auth.is_password() {
            return Err(Error::invalid(t!("engine.connection.not_password_auth", name = self.name)));
        }
        let revision = self.connections.revision_for(self.name, &self.stored)?;
        Ok(PasswordPrompt { selection: self, target, revision })
    }

    pub fn apply_edits<'e>(self, edits: impl IntoIterator<Item = ConnectionEdit<'e>>) -> Result<ConnectionInfo> {
        let Self { connections, name, mut stored } = self;
        let mut edits = edits.into_iter().peekable();
        if edits.peek().is_none() {
            return connections.info(name, &stored);
        }
        let revision = connections.revision_for(name, &stored)?;
        for edit in edits {
            connections.stage_edit(&mut stored, edit)?;
        }
        connections.publish_edit(name, &revision, stored)
    }

    pub fn rename(self, new: &str) -> Result<ConnectionInfo> {
        let Self { connections, name: old, stored: current } = self;
        store::validate_name(new)?;
        let mut info = connections.info(new, &current)?;
        let published = connections.store.rename_if_current(old, new, Some(&current))?;
        connections.evict_cached_provider(old);
        connections.evict_cached_provider(new);
        info.save_warning = connections.finish_save(new, None, &published.directory_sync);
        Ok(info)
    }

    pub fn remove(self) -> Result<ConnectionRemoval> {
        let Self { connections, name, stored } = self;
        let removal = connections.store.remove_if_current(name, Some(&stored))?;
        connections.evict_cached_provider(name);
        if removal.directory_sync.is_err() {
            return Ok(ConnectionRemoval {
                warning: Some(t!("engine.store.sync_unconfirmed")),
                report_retirement: Ok(()),
            });
        }
        let stored = removal.value;
        let warning =
            stored.password_account.as_deref().and_then(|account| connections.try_clean_passwords(Some(account)));
        let report_retirement = connections.retire_reports_for_id(name, &stored.id);
        Ok(ConnectionRemoval { warning, report_retirement })
    }
}

/// Carries the validated destination, never the password. Recheck before staging and again at publication.
pub struct PasswordPrompt<'a> {
    selection: SelectedConnection<'a>,
    target: EstablishedTarget,
    revision: String,
}

impl PasswordPrompt<'_> {
    pub fn save(self, password: &Secret) -> Result<ConnectionInfo> {
        let Self { selection: SelectedConnection { connections, name, mut stored }, target, revision } = self;
        if password.is_empty() {
            return Err(Error::invalid(t!("engine.connection.empty_password")));
        }
        let _password_edit = connections.store.lock_password_edits()?;
        if connections.route_revision(name)? != revision {
            return Err(culprit_protocol::SessionActionTarget::changed());
        }
        let account = connections.stage_password(
            &target,
            password,
            &stored.id,
            &Store::password_destination(&stored.spec())?,
            false,
        )?;
        stored.password_account = Some(account.clone());
        stored.password_env = None;
        match connections.publish_edit(name, &revision, stored) {
            Ok(info) => {
                if info.save_warning.is_none() {
                    connections.clean_unclaimed_passwords(None);
                }
                Ok(info)
            }
            Err(error) => {
                let warning = connections.clean_unclaimed_passwords(Some(&account));
                Err(with_password_cleanup_warning(error, warning.as_deref()))
            }
        }
    }
}
