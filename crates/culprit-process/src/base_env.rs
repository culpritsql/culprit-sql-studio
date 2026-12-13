/// Non-secret OS, locale, and CA-bundle environment variables safe to forward to CLI children.
/// Proxy URLs (`HTTP_PROXY`, `HTTPS_PROXY`, and lower-case forms) are excluded because they often
/// carry `user:pass@` credentials; callers that need proxy routing must validate them with
/// [`crate::forward_validated_proxy_env`].
pub const BASE_ENV: &[&str] = &[
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "XDG_RUNTIME_DIR",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "SystemRoot",
    "WINDIR",
    "COMSPEC",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "ProgramData",
    "PATHEXT",
];
