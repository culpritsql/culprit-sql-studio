#!/usr/bin/env python3
"""Keep a runner's local Ubuntu archive and add independent HTTPS mirrors for failover."""

from pathlib import Path
import re

# A slow mirror can keep transferring data without ever hitting APT's connection timeout.
# Retain the local archive only where the runner already advertises it, including its scheme.
RUNNER_ARCHIVES = ("https://azure.archive.ubuntu.com/ubuntu", "http://azure.archive.ubuntu.com/ubuntu")
# Independent operators remain available during an ubuntu.com DNS outage.
INDEPENDENT_ARCHIVE = "https://mirrors.ocf.berkeley.edu/ubuntu"
FALLBACK_MIRRORS = (
    INDEPENDENT_ARCHIVE,
    "https://archive.ubuntu.com/ubuntu",
    "https://mirrors.edge.kernel.org/ubuntu",
)
APT_NETWORK_CONF = (
    'Acquire::Languages "none";\n'
    'Acquire::ForceIPv4 "true";\n'
    'Acquire::Retries "3";\n'
    'Acquire::http::Timeout "10";\n'
    'Acquire::https::Timeout "10";\n'
)
DEFAULT_ARCHIVE = re.compile(
    r"https?://(?:azure\.archive|archive|security)\.ubuntu\.com/ubuntu/?(?=\s|$)"
)


def runner_mirror_list(original: str) -> str:
    urls = {line.split()[0].rstrip("/") for line in original.splitlines() if line.strip()}
    if not any(DEFAULT_ARCHIVE.fullmatch(url) or url in FALLBACK_MIRRORS for url in urls):
        return original
    local = next((url for url in RUNNER_ARCHIVES if url in urls), None)
    mirrors = (local, *FALLBACK_MIRRORS) if local else FALLBACK_MIRRORS
    return "".join(f"{url}\tpriority:{priority}\n" for priority, url in enumerate(mirrors, start=1))


def configure_mirror(apt_directory: Path) -> int:
    conf_dir = apt_directory / "apt.conf.d"
    conf_dir.mkdir(parents=True, exist_ok=True)
    conf_file = conf_dir / "99culprit-network"
    if not conf_file.is_file() or conf_file.read_text() != APT_NETWORK_CONF:
        conf_file.write_text(APT_NETWORK_CONF)
    sources = [apt_directory / "sources.list"]
    sources.extend(apt_directory.glob("sources.list.d/*.list"))
    sources.extend(apt_directory.glob("sources.list.d/*.sources"))
    # GitHub runners use mirror+file sources. Keep their references and update the underlying lists.
    sources.extend(apt_directory.glob("*mirrors*.txt"))
    changed = 0
    for source in sources:
        if not source.is_file():
            continue
        original = source.read_text()
        if source.suffix == ".txt":
            updated = runner_mirror_list(original)
        else:
            updated = DEFAULT_ARCHIVE.sub(INDEPENDENT_ARCHIVE, original)
        if updated != original:
            source.write_text(updated)
            changed += 1
    return changed


if __name__ == "__main__":
    changed = configure_mirror(Path("/etc/apt"))
    print(f"Updated {changed} Ubuntu archive files and retained the APT signature policy")
