//! Desktop authentication capability; native work remains with the existing Workspace owner.
use super::localization::AppLang;
use super::workspace::Ws;
use crate::sign_in_page;
use culprit_auth::{DeviceCodePrompt, SignInEvent};
use culprit_model::error::Result;
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, State};
use tauri::{Emitter, Manager};

/// The device code being shown, so "Open the sign-in page" opens Microsoft's page and nothing the webview asks for.
#[derive(Default)]
pub(crate) struct SignIn(Arc<Mutex<Option<DeviceCodePrompt>>>);
#[tauri::command]
pub(crate) fn cancel_sign_in(ws: Ws) {
    ws.connections().cancel_sign_in();
}
#[tauri::command]
pub(crate) async fn open_sign_in_page(ws: Ws<'_>, sign_in: State<'_, SignIn>, lang: AppLang<'_>) -> Result<()> {
    let pending = Arc::clone(&sign_in.0);
    let language = lang.current();
    ws.blocking().run(move || language.run(|| sign_in_page::open_pending(&pending))).await
}
pub(crate) fn on_sign_in(handle: &AppHandle, event: SignInEvent) {
    if let Some(state) = handle.try_state::<SignIn>()
        && let Ok(mut current) = state.0.lock()
    {
        *current = match &event {
            SignInEvent::Code { prompt } => Some(prompt.clone()),
            _ => None,
        };
    }
    let _ = handle.emit("entra-sign-in", &event);
}
