//! Desktop authentication capability; native work remains with the existing Workspace owner.
use super::localization::AppLang;
use super::workspace::Ws;
use crate::sign_in_page::SignIn;
use culprit_auth::SignInEvent;
use culprit_model::error::Result;
use tauri::{AppHandle, State};
use tauri::{Emitter, Manager};

#[tauri::command]
pub(crate) fn cancel_sign_in(ws: Ws, sign_in: State<'_, SignIn>) {
    sign_in.cancel();
    ws.connections().cancel_sign_in();
}
#[tauri::command]
pub(crate) async fn open_sign_in_page(ws: Ws<'_>, sign_in: State<'_, SignIn>, lang: AppLang<'_>) -> Result<()> {
    lang.current().run_async(sign_in.open_pending(ws.blocking())).await
}
pub(crate) fn on_sign_in(handle: &AppHandle, event: SignInEvent) {
    if let Some(state) = handle.try_state::<SignIn>() {
        state.update(&event);
    }
    let _ = handle.emit("entra-sign-in", &event);
}
