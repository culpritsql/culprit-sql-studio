//! Keep a displayed connection bound to the row that supplied its identity.
//! No lock is held while a person answers a prompt or a candidate edit is validated.
use super::{
    ConnectionEdit, ConnectionInfo, ConnectionRemoval, Connections, EstablishedTarget, SavedRoute, Store,
    StoredConnection, store, with_password_cleanup_warning,
};
use culprit_model::{
    Secret,
    error::{Error, Result},
    t,
};

/// The connection a person chose: the saved row itself, not its name. Work done with it reaches that row or is refused,
/// whatever the name means by then.
pub struct SelectedConnection<'a> {
    connections: &'a Connections<'a>,
    name: &'a str,
    stored: StoredConnection,
}

impl Connections<'_> {
    /// The connection a name means now. A caller that only has a name, such as the CLI, resolves it once and keeps this.
    pub fn select<'a>(&'a self, name: &'a str) -> Result<SelectedConnection<'a>> {
        Ok(SelectedConnection { connections: self, name, stored: self.store.get(name)? })
    }

    /// The connection a name means now, if any is saved under it.
    pub fn try_select<'a>(&'a self, name: &'a str) -> Result<Option<SelectedConnection<'a>>> {
        Ok(self.store.get_optional(name)?.map(|stored| SelectedConnection { connections: self, name, stored }))
    }

    /// Check the identity displayed by the caller before admitting a saved edit, even for an orphaned engine.
    pub fn displayed<'a>(&'a self, name: &'a str, preference_scope: &str) -> Result<SelectedConnection<'a>> {
        let selection = self.select(name)?;
        selection.stored.require_scope(preference_scope)?;
        Ok(selection)
    }

    /// Bind the alias and the displayed endpoint to the same row used for replay or provider admission.
    pub fn displayed_target<'a>(&'a self, name: &'a str, preference_scope: &str) -> Result<SelectedConnection<'a>> {
        let selection =
            self.try_select(name)?.ok_or_else(|| culprit_model::error_detail::CollectionStop::SourceChanged.error())?;
        selection.stored.require_scope(preference_scope)?;
        Ok(selection)
    }

    /// Select the connection named in a session-action route; `Execution::interrupt_session` checks its environment and revision.
    pub fn session_action<'a>(
        &'a self,
        route: &'a culprit_protocol::SessionActionRoute,
    ) -> Result<SelectedConnection<'a>> {
        self.select(&route.connection)
    }

    /// A caller prompting by alias must keep this receipt across the wait for input.
    pub fn password_prompt<'a>(&'a self, name: &'a str) -> Result<PasswordPrompt<'a>> {
        self.select(name)?.password_prompt()
    }
}

impl<'a> SelectedConnection<'a> {
    pub fn name(&self) -> &'a str {
        self.name
    }

    pub(crate) fn stored(&self) -> &StoredConnection {
        &self.stored
    }

    pub(crate) fn duplicate(&self) -> Self {
        Self { connections: self.connections, name: self.name, stored: self.stored.clone() }
    }

    pub fn info(&self) -> Result<ConnectionInfo> {
        self.connections.info(self.name, &self.stored)
    }

    /// What this connection's provider can collect, read without its credentials.
    pub fn telemetry_recipes(&self) -> Result<Vec<culprit_core::telemetry::RecipeDescriptor>> {
        let registration = self.connections.connection_registration_at(self.name, &self.stored)?;
        Ok(registration.telemetry_recipes().to_vec())
    }

    pub(crate) fn route(&self) -> Result<SavedRoute> {
        self.connections.capture_saved_route(self.name, self.stored.clone())
    }

    pub(crate) async fn probe_with_metadata(
        &self,
        observation: crate::ProviderOperationObservation,
    ) -> Result<(ConnectionInfo, crate::ProviderCall<culprit_model::ServerInfo>)> {
        observation.require_kind(culprit_protocol::provider_observation::ProviderReadKind::Probe)?;
        let route = self.route()?;
        let (info, _) = self.connections.connection_at_route_in(&route, self.connections.roster)?;
        let call = self.connections.probe_saved_route(route, super::SavedProbe::Current, observation).await?;
        Ok((info, call))
    }

    pub fn password_prompt(self) -> Result<PasswordPrompt<'a>> {
        let target = self.connections.establish_target(&self.stored.engine, &self.stored.auth)?;
        if !self.stored.auth.is_password() {
            return Err(Error::invalid(t!("engine.connection.not_password_auth", name = self.name)));
        }
        Ok(PasswordPrompt { selection: self, target })
    }

    pub fn apply_edits<'e>(self, edits: impl IntoIterator<Item = ConnectionEdit<'e>>) -> Result<ConnectionInfo> {
        let mut edits = edits.into_iter().peekable();
        if edits.peek().is_none() {
            return self.info();
        }
        let mut candidate = self.stored.clone();
        for edit in edits {
            self.connections.stage_edit(&mut candidate, edit)?;
        }
        self.connections.publish_edit(self.name, &self.stored, candidate)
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
        let report_retirement = connections.retire_unowned_reports(&stored.id, name);
        Ok(ConnectionRemoval { warning, report_retirement })
    }
}

/// Carries the validated destination, never the password. Recheck before staging and again at publication.
pub struct PasswordPrompt<'a> {
    selection: SelectedConnection<'a>,
    target: EstablishedTarget,
}

impl PasswordPrompt<'_> {
    pub fn save(self, password: &Secret) -> Result<ConnectionInfo> {
        let Self { selection: SelectedConnection { connections, name, stored }, target } = self;
        if password.is_empty() {
            return Err(Error::invalid(t!("engine.connection.empty_password")));
        }
        let _password_edit = connections.store.lock_password_edits()?;
        connections.store.get(name)?.require_unchanged(&stored)?;
        let account = connections.stage_password(
            &target,
            password,
            &stored.id,
            &Store::password_destination(&stored.spec())?,
            false,
        )?;
        let mut candidate = stored.clone();
        candidate.password_account = Some(account.clone());
        candidate.password_env = None;
        match connections.publish_edit(name, &stored, candidate) {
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
