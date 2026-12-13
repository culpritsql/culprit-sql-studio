//! Keep the exact admitted dashboard associated with a process-local live selection.
use super::SavedRoute;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use culprit_model::reports::dashboard::Dashboard;
use culprit_model::{
    error::{Error, Result},
    t,
};
use ring::rand::{SecureRandom, SystemRandom};
use std::{collections::VecDeque, sync::Mutex};

const MAX_DISPLAYED_BOARDS: usize = 128;

#[derive(Default)]
pub(crate) struct DashboardBindings(Mutex<VecDeque<Displayed>>);

struct Displayed {
    token: String,
    saved_id: String,
    revision: String,
    dashboard: Dashboard,
}

fn changed() -> Error {
    Error::invalid(t!("engine.execution.live_elsewhere"))
}

impl DashboardBindings {
    pub(crate) fn issue(&self, route: &SavedRoute, dashboard: &Dashboard) -> Result<String> {
        let mut entries = self.0.lock().map_err(|_| changed())?;
        if let Some(position) =
            entries.iter().position(|entry| entry.matches_route(route) && entry.dashboard == *dashboard)
        {
            let entry = entries.remove(position).ok_or_else(changed)?;
            let token = entry.token.clone();
            entries.push_back(entry);
            return Ok(token);
        }
        let mut bytes = [0; 32];
        SystemRandom::new().fill(&mut bytes).map_err(|_| changed())?;
        let token = URL_SAFE_NO_PAD.encode(bytes);
        if entries.len() == MAX_DISPLAYED_BOARDS {
            entries.pop_front();
        }
        entries.push_back(Displayed {
            token: token.clone(),
            saved_id: route.stored.id.clone(),
            revision: route.revision.clone(),
            dashboard: dashboard.clone(),
        });
        Ok(token)
    }

    pub(crate) fn board(&self, route: &SavedRoute, report_id: &str, binding: &str) -> Result<Dashboard> {
        if binding.len() != 43 {
            return Err(changed());
        }
        let mut entries = self.0.lock().map_err(|_| changed())?;
        let position = entries
            .iter()
            .position(|entry| {
                entry.token == binding && entry.dashboard.report_id == report_id && entry.matches_route(route)
            })
            .ok_or_else(changed)?;
        let entry = entries.remove(position).ok_or_else(changed)?;
        let dashboard = entry.dashboard.clone();
        entries.push_back(entry);
        Ok(dashboard)
    }
}

impl Displayed {
    fn matches_route(&self, route: &SavedRoute) -> bool {
        self.dashboard.connection == route.name && self.saved_id == route.stored.id && self.revision == route.revision
    }
}
