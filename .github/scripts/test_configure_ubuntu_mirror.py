from contextlib import contextmanager, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
from pathlib import Path
import tempfile
import threading
import time
import unittest

import configure_ubuntu_mirror
from configure_ubuntu_mirror import APT_NETWORK_CONF, FALLBACK_MIRRORS, INDEPENDENT_ARCHIVE, sends_enough


def configure_mirror(apt, slow=()):
    return configure_ubuntu_mirror.configure_mirror(apt, lambda url: url not in slow)


@contextmanager
def archive(parts, pause=0.0):
    class Archive(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            try:
                for _ in range(parts):
                    self.wfile.write(bytes(100_000))
                    time.sleep(pause)
            except OSError:
                pass  # Whoever measures has seen enough.

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Archive) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield f"http://127.0.0.1:{server.server_port}/Packages.gz"
        server.shutdown()


class UbuntuMirrorTests(unittest.TestCase):
    def test_legacy_sources_keep_security_suites_components_and_signing_options(self):
        with tempfile.TemporaryDirectory() as directory:
            apt = Path(directory)
            source = apt / "sources.list"
            original = (
                "deb [signed-by=/ubuntu.gpg] http://azure.archive.ubuntu.com/ubuntu/ jammy main universe\n"
                "deb https://security.ubuntu.com/ubuntu jammy-security main universe\n"
            )
            source.write_text(original)
            self.assertEqual(configure_mirror(apt), 1)
            self.assertEqual(source.read_text(), original.replace(
                "http://azure.archive.ubuntu.com/ubuntu/", INDEPENDENT_ARCHIVE
            ).replace("https://security.ubuntu.com/ubuntu", INDEPENDENT_ARCHIVE))

    def test_deb822_sources_keep_their_signature_policy_and_all_pockets(self):
        with tempfile.TemporaryDirectory() as directory:
            apt = Path(directory)
            sources = apt / "sources.list.d"
            sources.mkdir()
            source = sources / "ubuntu.sources"
            original = (
                "Types: deb\nURIs: https://archive.ubuntu.com/ubuntu/\n"
                "Suites: resolute resolute-updates resolute-backports resolute-security\n"
                "Components: main universe\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n"
            )
            source.write_text(original)
            configure_mirror(apt)
            self.assertEqual(source.read_text(), original.replace(
                "https://archive.ubuntu.com/ubuntu/", INDEPENDENT_ARCHIVE
            ))

    def test_runner_mirror_lists_change_without_breaking_their_file_references(self):
        with tempfile.TemporaryDirectory() as directory:
            apt = Path(directory)
            source = apt / "sources.list"
            reference = "deb mirror+file:/etc/apt/apt-mirrors.txt jammy main\n"
            source.write_text(reference)
            mirrors = apt / "apt-mirrors.txt"
            mirrors.write_text(
                "http://azure.archive.ubuntu.com/ubuntu/\tpriority:1\n"
                "http://archive.ubuntu.com/ubuntu/\tpriority:2\n"
                "http://security.ubuntu.com/ubuntu/\tpriority:3\n"
            )
            self.assertEqual(configure_mirror(apt), 1)
            self.assertEqual(source.read_text(), reference)
            entries = [line.split() for line in mirrors.read_text().splitlines()]
            urls = [url for url, _ in entries]
            self.assertEqual(entries[0], ["http://azure.archive.ubuntu.com/ubuntu", "priority:1"])
            self.assertIn("https://mirrors.ocf.berkeley.edu/ubuntu", urls)
            self.assertEqual(len(set(urls)), len(urls))
            for position, (url, priority) in enumerate(entries[1:], 2):
                self.assertTrue(url.startswith("https://"))
                self.assertEqual(priority, f"priority:{position}")
            self.assertEqual(configure_mirror(apt), 0)

    def test_a_slow_archive_goes_behind_the_first_fast_one_and_stays_as_a_reserve(self):
        local = "http://azure.archive.ubuntu.com/ubuntu"
        for slow, order in [
            ([local], [*FALLBACK_MIRRORS[:1], local, *FALLBACK_MIRRORS[1:]]),
            ([local, FALLBACK_MIRRORS[0]], [FALLBACK_MIRRORS[1], local, FALLBACK_MIRRORS[0], FALLBACK_MIRRORS[2]]),
            ([local, *FALLBACK_MIRRORS], [local, *FALLBACK_MIRRORS]),
        ]:
            with self.subTest(slow=slow), tempfile.TemporaryDirectory() as directory:
                mirrors = Path(directory) / "apt-mirrors.txt"
                mirrors.write_text(f"{local}/\tpriority:1\n")
                configure_mirror(Path(directory), slow)
                self.assertEqual([line.split()[0] for line in mirrors.read_text().splitlines()], order)

    def test_an_archive_is_fast_only_if_enough_arrives_in_time(self):
        with archive(20) as fast, archive(20, pause=0.5) as slow, archive(1) as short:
            self.assertEqual([sends_enough(url) for url in (fast, slow, short)], [True, False, False])
        self.assertFalse(sends_enough(fast), "nobody answers any more")

    def test_https_only_mirrors_do_not_acquire_an_http_runner_address(self):
        with tempfile.TemporaryDirectory() as directory:
            apt = Path(directory)
            mirrors = apt / "apt-mirrors.txt"
            mirrors.write_text("https://archive.ubuntu.com/ubuntu/\n")
            configure_mirror(apt)
            self.assertNotIn("http://", mirrors.read_text())
            self.assertIn("https://archive.ubuntu.com/ubuntu", mirrors.read_text())
            self.assertEqual(configure_mirror(apt), 0)

    def test_https_runner_archive_keeps_its_scheme_and_has_one_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            apt = Path(directory)
            mirrors = apt / "apt-mirrors.txt"
            archive = "https://azure.archive.ubuntu.com/ubuntu"
            mirrors.write_text(f"http://azure.archive.ubuntu.com/ubuntu\n{archive}/\tpriority:3\n")
            configure_mirror(apt)
            self.assertEqual(mirrors.read_text().splitlines()[0], f"{archive}\tpriority:1")
            self.assertEqual(mirrors.read_text().count("azure.archive.ubuntu.com"), 1)

    def test_noninteractive_installs_skip_optional_package_description_translations(self):
        with tempfile.TemporaryDirectory() as directory:
            apt = Path(directory)
            configure_mirror(apt)
            conf = (apt / "apt.conf.d" / "99culprit-network").read_text()
            self.assertIn('Acquire::Languages "none";', conf.splitlines())

    def test_only_sources_of_ubuntu_stay_and_a_second_run_changes_nothing(self):
        microsoft = "https://packages.microsoft.com/ubuntu/26.04/prod"
        ubuntu = "deb mirror+file:/etc/apt/apt-mirrors.txt resolute main\n"
        stanza = "Types: deb\nURIs: {}\nSuites: resolute\nComponents: main\n"
        runner = stanza.format("mirror+file:/etc/apt/apt-mirrors.txt")
        for name, original, kept in [
            ("microsoft-prod.list", f"deb [arch=amd64] {microsoft} resolute main\n", ""),
            ("microsoft-prod.sources", stanza.format(microsoft), ""),
            ("both.list", f"# Ours\n{ubuntu}deb {microsoft} resolute main\n", f"# Ours\n{ubuntu}"),
            ("both.sources", f"{runner}\n# Microsoft\n{stanza.format(microsoft)}", f"{runner}\n"),
            ("other-host.list", "deb https://ubuntu.com.example.net/ubuntu resolute main\n", ""),
            ("ports.list", "deb http://ports.ubuntu.com/ubuntu-ports resolute main\n", "deb http://ports.ubuntu.com/ubuntu-ports resolute main\n"),
            ("changed.list", f"deb {INDEPENDENT_ARCHIVE} jammy main\n", f"deb {INDEPENDENT_ARCHIVE} jammy main\n"),
        ]:
            with self.subTest(source=name), tempfile.TemporaryDirectory() as directory, redirect_stdout(io.StringIO()) as said:
                apt = Path(directory)
                source = apt / "sources.list.d" / name
                source.parent.mkdir()
                source.write_text(original)
                configure_mirror(apt)
                self.assertEqual(source.read_text(), kept)
                self.assertEqual(f"Left out of {name}: " in said.getvalue(), kept != original)
                self.assertEqual(configure_mirror(apt), 0)
                self.assertEqual((apt / "apt.conf.d" / "99culprit-network").read_text(), APT_NETWORK_CONF)

    def test_no_workflow_asks_the_sources_before_they_are_configured(self):
        steps = [step for workflow in (Path(__file__).parents[1] / "workflows").glob("*.yml") for step in workflow.read_text().split("run: ")]
        asking = [step.split("apt-get update")[0] for step in steps if "apt-get update" in step]
        self.assertTrue(asking)
        for before in asking:
            self.assertIn("configure_ubuntu_mirror.py", before)

    def test_a_list_of_mirrors_for_something_else_stays_as_it_is(self):
        with tempfile.TemporaryDirectory() as directory:
            mirrors = Path(directory) / "custom-mirrors.txt"
            mirrors.write_text("https://packages.microsoft.com/ubuntu/26.04/prod\n")
            self.assertEqual(configure_mirror(Path(directory)), 0)
            self.assertEqual(mirrors.read_text(), "https://packages.microsoft.com/ubuntu/26.04/prod\n")


if __name__ == "__main__":
    unittest.main()
