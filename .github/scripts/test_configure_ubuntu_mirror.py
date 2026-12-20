import tempfile
import unittest
from pathlib import Path

from configure_ubuntu_mirror import APT_NETWORK_CONF, INDEPENDENT_ARCHIVE, configure_mirror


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

    def test_unrelated_repositories_remain_unchanged_and_reconfiguration_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            apt = Path(directory)
            source = apt / "sources.list"
            original = "deb https://packages.microsoft.com/ubuntu/26.04/prod resolute main\n"
            source.write_text(original)
            unrelated_mirrors = apt / "custom-mirrors.txt"
            unrelated_mirrors.write_text("https://packages.microsoft.com/ubuntu/26.04/prod\n")
            self.assertEqual(configure_mirror(apt), 0)
            self.assertEqual(source.read_text(), original)
            self.assertEqual(unrelated_mirrors.read_text(), "https://packages.microsoft.com/ubuntu/26.04/prod\n")
            source.write_text(f"deb {INDEPENDENT_ARCHIVE} jammy main\n")
            self.assertEqual(configure_mirror(apt), 0)
            self.assertEqual(
                (apt / "apt.conf.d" / "99culprit-network").read_text(),
                APT_NETWORK_CONF,
            )


if __name__ == "__main__":
    unittest.main()
