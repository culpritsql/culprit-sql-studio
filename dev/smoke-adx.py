#!/usr/bin/env python3
"""Functional Kusto correctness on an owned x86 Linux emulator. No credentials, cloud access or benchmarks."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
import platform
import subprocess
import time
import urllib.error
import urllib.request
from telemetry_fixture import ROOT, command, remove, run_test, test_binary

IMAGE = "mcr.microsoft.com/azuredataexplorer/kustainer-linux@sha256:983a27314b6dfa91a950bdf8fb4c6c2b8ce0d61fecf7decbcf370b3fdbfaa3a7"
# Full selectors let the repository check match each ignored Rust test to this CI step.
TESTS = (
    "adapter_conformance::adx::emulator::published_diagnoses",
    "adapter_conformance::adx::emulator::new_finding_alerts_first_window",
    "adapter_conformance::adx::emulator::new_finding_alerts_next_window",
    "adapter_conformance::adx::emulator::several_analyses",
    "adapter_conformance::adx::emulator::new_incident_alerts",
    "adapter_conformance::adx::emulator::incident_arrivals",
    "adapter_conformance::adx::emulator::operational_views",
    "adapter_conformance::adx::emulator::functional_contract_and_canonical_sets",
)
OWNER_LABEL = "dev.culprit.kusto"


def wait_for_engine(port):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + 180
    while True:
        try:
            request = urllib.request.Request(f"http://127.0.0.1:{port}/v1/rest/mgmt", method="POST",
                                            data=b'{"csl":".show cluster"}',
                                            headers={"Content-Type": "application/json"})
            with opener.open(request, timeout=3) as response:
                reply = json.load(response)
                if response.status == 200 and reply.get("Tables") and not reply.get("error"):
                    return
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            pass
        if time.monotonic() >= deadline:
            raise RuntimeError("The owned emulator did not become ready")
        time.sleep(0.5)


@contextmanager
def fixture():
    """Each case owns its tables, publication history and ingestion-time policy."""
    container = command(["docker", "run", "--detach", "--rm", "--platform", "linux/amd64",
                         "--label", OWNER_LABEL, "--memory", "4g", "--cpus", "2",
                         "--publish", "127.0.0.1::8080", "--env", "ACCEPT_EULA=Y", IMAGE],
                        timeout=600, text=True, stdout=subprocess.PIPE).stdout.strip()
    try:
        mapping = command(["docker", "port", container, "8080/tcp"], text=True, stdout=subprocess.PIPE).stdout.strip()
        if not mapping.startswith("127.0.0.1:"):
            raise RuntimeError("The owned emulator must bind loopback only")
        port = int(mapping.rsplit(":", 1)[1])
        wait_for_engine(port)
        yield port
    except Exception:
        command(["docker", "logs", container], timeout=10)
        raise
    finally:
        remove(container)


def main(*, parallel=False):
    # Refuse before compilation, image downloads or container creation. ARM emulation cannot establish this gate.
    if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        raise RuntimeError("Kusto correctness requires an x86 Linux runner; ARM is not supported")
    template = ROOT / "crates/telemetry/culprit-store-adx/src/kql/friendly.kql"
    template_digest = hashlib.sha256(template.read_bytes()).hexdigest()
    binary = test_binary("culprit-workspace", integration="all", features=("adapter-conformance",))

    def check(test):
        print(f"Running {test}", flush=True)
        with fixture() as port:
            try:
                run_test(binary, test, {"CULPRIT_TEST_KUSTO_PORT": str(port),
                                        "CULPRIT_TEST_KUSTO_FRIENDLY_SHA256": template_digest})
            except subprocess.TimeoutExpired as failure:
                # The test runner captures both streams. Retain the last completed window on a timeout.
                if failure.stdout:
                    print(failure.stdout.decode(errors="replace"), flush=True)
                raise

    if parallel:
        # Each emulator is limited to two CPUs and 4 GiB. Keep smaller local hosts serial by default.
        with ThreadPoolExecutor(max_workers=2) as workers:
            list(workers.map(check, TESTS))
    else:
        for test in TESTS:
            check(test)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parallel", action="store_true", help="Run at most two isolated emulators at once")
    main(parallel=parser.parse_args().parallel)
