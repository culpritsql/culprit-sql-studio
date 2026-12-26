//! Observed client labels. These do not establish native session identity.

use crate::ClientName;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ActivityClient {
    pub application: Option<ClientName>,
    pub user: Option<ClientName>,
    pub host: Option<ClientName>,
}
impl ActivityClient {
    pub fn is_valid(&self) -> bool {
        [&self.application, &self.user, &self.host]
            .into_iter()
            .all(|value| value.as_deref().is_none_or(|value| value.len() <= 512))
    }

    /// The login and the application, which together recognize the same program another time. `None` if one of them isn't
    /// known, because then it could be anybody's. The host is no part of it: a container has another one each time.
    pub fn program(&self) -> Option<(&ClientName, &ClientName)> {
        let login = self.user.as_ref().filter(|name| !name.is_empty())?;
        let application = self.application.as_ref().filter(|name| !name.is_empty())?;
        Some((login, application))
    }

    /// See [`ClientName::shown`].
    pub fn shown(&self) -> Self {
        let mut shown = self.clone();
        shown.hide_secrets();
        shown
    }

    /// See [`ClientName::hide_secrets`].
    pub fn hide_secrets(&mut self) {
        for name in [&mut self.application, &mut self.user, &mut self.host].into_iter().flatten() {
            name.hide_secrets();
        }
    }
}
