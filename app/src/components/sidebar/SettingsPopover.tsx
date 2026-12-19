import { Monitor, Moon, Settings, Sun } from "lucide-react";
import { chooseLanguage } from "../../lib/language-choice";
import { languages, t, useLanguageChoice } from "../../lib/i18n";
import { useTheme } from "../../lib/theme";
import { Popover } from "../ui/Popover";

/** Theme and language: chosen once, so they wait behind the gear instead of filling the sidebar's foot. */
export function SettingsPopover() {
  return (
    <Popover label={t("ui.sidebar.settings")} placement="above" triggerClassName="nav-item sidebar-settings"
      trigger={<><Settings size={15} aria-hidden />{t("ui.sidebar.settings")}</>}>
      <ThemeChoice />
      <LanguageChoice />
    </Popover>
  );
}

function ThemeChoice() {
  const [theme, , setTheme] = useTheme();
  const choices = [
    { value: "system", icon: <Monitor size={12} />, label: t("ui.sidebar.theme_system") },
    { value: "light", icon: <Sun size={12} />, label: t("ui.sidebar.theme_light") },
    { value: "dark", icon: <Moon size={12} />, label: t("ui.sidebar.theme_dark") },
  ] as const;
  return (
    <div className="sidebar-setting">
      <span id="sidebar-theme-label">{t("ui.sidebar.theme")}</span>
      <span className="theme-seg" role="radiogroup" aria-labelledby="sidebar-theme-label">
        {choices.map((choice) => (
          <button type="button" key={choice.value} role="radio" aria-checked={theme === choice.value} aria-label={choice.label}
            title={choice.label} className={theme === choice.value ? "on" : ""} onClick={() => setTheme(choice.value)}>
            {choice.icon}
          </button>
        ))}
      </span>
    </div>
  );
}

function LanguageChoice() {
  const { selected } = useLanguageChoice();
  return (
    <label className="sidebar-setting">
      {t("ui.sidebar.language")}
      <select className="language-select" value={selected} onChange={(event) => chooseLanguage(event.target.value)}>
        {languages().map((choice) => (
          <option key={choice.code} value={choice.code} lang={choice.code}>{choice.name}</option>
        ))}
      </select>
    </label>
  );
}
