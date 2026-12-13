//! Desktop localization capability; each app instance owns its active [`LanguageContext`].
use culprit_model::i18n::LanguageContext;
use std::sync::{Arc, RwLock};
use tauri::State;

#[derive(Clone, Default)]
pub(crate) struct AppLanguage(Arc<RwLock<LanguageContext>>);

impl AppLanguage {
    pub(crate) fn current(&self) -> LanguageContext {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(crate) fn set(&self, code: &str) -> bool {
        let Some(language) = LanguageContext::try_new(code) else { return false };
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = language;
        true
    }
}

pub(crate) type AppLang<'a> = State<'a, AppLanguage>;

/// Word what the app reads from now on (findings, notes, plan insights) in `code`, the language the app is shown in.
/// Whether Culprit has that language; English stays otherwise.
#[tauri::command]
pub(crate) fn set_language(language: AppLang<'_>, code: String) -> bool {
    language.set(&code)
}
