#!/usr/bin/env python3
"""Keep a runner's local Ubuntu archive, add independent HTTPS mirrors for failover and leave out all other sources."""

from pathlib import Path
import re
import time
import urllib.request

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
# APT changes the mirror when one doesn't answer, but not when one is slow. On 29 December 2026 the runner's own archive sent
# 80 kB a second, and a job that needs 69 MB ran into its limit of 15 minutes. Usually it sends more than 5 MB a second.
SAMPLE = "dists/{release}/main/binary-amd64/Packages.gz"
SAMPLE_BYTES = 1_000_000
SAMPLE_SECONDS = 2
DEFAULT_ARCHIVE = re.compile(
    r"https?://(?:azure\.archive|archive|security)\.ubuntu\.com/ubuntu/?(?=\s|$)"
)


# What an active source of Ubuntu names: an archive of its maker, one of the mirrors above, or the runner's list of them.
UBUNTU_SOURCE = re.compile(
    r"https?://(?:[\w-]+\.)*ubuntu\.com/|mirror\+file:/etc/apt/apt-mirrors\.txt(?=\s|$)|"
    + "|".join(re.escape(url) + r"/?(?=\s|$)" for url in FALLBACK_MIRRORS)
)


def only_ubuntu(source: Path, original: str) -> str:
    """GitHub's image also asks Microsoft's archive. No job installs anything from there, and `apt-get update` with
    `APT::Update::Error-Mode=any` fails as soon as one source does."""
    between = "\n\n" if source.suffix == ".sources" else "\n"
    entries, kept = original.split(between), []
    for entry in entries:
        active = "\n".join(line for line in entry.splitlines() if not line.lstrip().startswith("#"))
        if not active.strip() or UBUNTU_SOURCE.search(active):
            kept.append(entry)
        else:
            print(f"Left out of {source.name}: {' '.join(active.split())}")
    return original if kept == entries else "".join(entry.strip("\n") + between for entry in kept if entry.strip())


def is_fast(url: str) -> bool:
    release = re.search(r"^VERSION_CODENAME=(\w+)", Path("/etc/os-release").read_text(), re.MULTILINE)
    return sends_enough(f"{url}/{SAMPLE.format(release=release[1])}")


def sends_enough(url: str) -> bool:
    end, received = time.monotonic() + SAMPLE_SECONDS, 0
    try:
        with urllib.request.urlopen(url, timeout=SAMPLE_SECONDS) as response:
            while received < SAMPLE_BYTES and time.monotonic() < end:
                part = response.read1(65536)
                if not part:
                    break
                received += len(part)
    except OSError:
        return False
    return received >= SAMPLE_BYTES


def runner_mirror_list(original: str, is_fast) -> str:
    urls = {line.split()[0].rstrip("/") for line in original.splitlines() if line.strip()}
    if not any(DEFAULT_ARCHIVE.fullmatch(url) or url in FALLBACK_MIRRORS for url in urls):
        return original
    local = next((url for url in RUNNER_ARCHIVES if url in urls), None)
    mirrors = (local, *FALLBACK_MIRRORS) if local else FALLBACK_MIRRORS
    first = next((url for url in mirrors if is_fast(url)), mirrors[0])
    mirrors = (first, *(url for url in mirrors if url != first))
    return "".join(f"{url}\tpriority:{priority}\n" for priority, url in enumerate(mirrors, start=1))


def configure_mirror(apt_directory: Path, is_fast=is_fast) -> int:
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
            updated = runner_mirror_list(original, is_fast)
        else:
            updated = DEFAULT_ARCHIVE.sub(INDEPENDENT_ARCHIVE, only_ubuntu(source, original))
        if updated != original:
            source.write_text(updated)
            changed += 1
    return changed


if __name__ == "__main__":
    changed = configure_mirror(Path("/etc/apt"))
    print(f"Updated {changed} files of APT's sources and retained the signature policy")
