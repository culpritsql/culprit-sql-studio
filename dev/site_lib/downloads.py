"""The website's Studio downloads, matched to published release assets."""

from dataclasses import dataclass

DOWNLOAD_BASE = "https://github.com/culpritsql/culprit-sql-studio/releases/latest/download/"


@dataclass(frozen=True)
class StudioDownload:
    platform: str
    title: str
    label_key: str
    filename: str
    description: str

    @property
    def href(self) -> str:
        return DOWNLOAD_BASE + self.filename


MAC = StudioDownload(
    "mac", "macOS", "download_mac", "Culprit-SQL-Studio-macOS.dmg", "Apple Silicon & Intel (.dmg)"
)
WINDOWS = StudioDownload(
    "windows", "Windows", "download_win", "Culprit-SQL-Studio-Windows-x64-setup.exe", "Windows x64 Installer (.exe)"
)
LINUX = StudioDownload(
    "linux", "Linux", "download_linux", "Culprit-SQL-Studio-Linux-x86_64.AppImage", "x86_64 AppImage & .deb"
)
STUDIO_DOWNLOADS = (MAC, WINDOWS, LINUX)
DEBIAN_PACKAGE = "Culprit-SQL-Studio-Linux-amd64.deb"
DEBIAN_URL = DOWNLOAD_BASE + DEBIAN_PACKAGE


def validate_downloads(release: dict) -> None:
    """Catch renamed or missing artifacts before publishing broken download links."""
    expected = {item.filename for item in STUDIO_DOWNLOADS} | {DEBIAN_PACKAGE}
    published = {asset["name"] for asset in release["assets"]}
    missing = expected - published
    if missing:
        raise ValueError(f"{release['tag']} is missing declared Studio downloads {', '.join(sorted(missing))}")
