"""Offline release publication and Studio download links."""

from datetime import datetime
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from xml.etree import ElementTree

from dev.site_lib import downloads, pages, releases


ROOT = Path(__file__).resolve().parents[2]


class ReleasePublicationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        seed = self.root / "site/data/releases.json"
        seed.parent.mkdir(parents=True)
        self.recorded = {
            "repo": "culprit-sql-studio",
            "product": "studio",
            "productLabel": "Culprit SQL Studio",
            "name": "Culprit SQL Studio 1.0.1",
            "tag": "v1.0.1",
            "publishedAt": "2026-03-16T00:15:00+02:00",
            "url": "https://example.com/v1.0.1",
            "assets": [],
        }
        seed.write_text(json.dumps([self.recorded]))
        (self.root / "CHANGELOG.md").write_text(
            "## 1.0.2\nNewer notes\n## 1.0.1\nPublished notes\n## 1.0.0\nOlder notes\n"
        )

    def render_offline(self, day):
        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):
                return cls(2040, 4, day, tzinfo=tz)

        with patch.object(releases, "datetime", Clock), patch.dict(os.environ, CULPRIT_FETCH_RELEASES="0"):
            records = releases.load_releases(self.root)
            releases.write_releases_rss(self.root, records)
            return records, (self.root / "releases/rss.xml").read_bytes()

    def test_only_recorded_dates_reach_metadata_and_rss_on_both_build_days(self):
        records, rss = self.render_offline(12)
        self.assertEqual((records, rss), self.render_offline(13))
        self.assertEqual([r["tag"] for r in records], ["v1.0.2", "v1.0.1", "v1.0.0"])
        self.assertEqual([r["dateShort"] for r in records], [None, "2026-03-15", None])
        items = ElementTree.fromstring(rss).findall("./channel/item")
        self.assertEqual([item.findtext("pubDate") for item in items], [None, "Sun, 15 Mar 2026 22:15:00 +0000", None])
        for record in (records[0], records[2]):
            self.assertIsNone(record["publishedAt"])
            page = pages.build_release_detail_page(record)
            self.assertNotIn("datePublished", page)
            self.assertNotIn("<time", page)
            self.assertEqual(releases.release_markdown(record).splitlines()[0], "# " + record["name"])
        self.assertIn('datetime="2026-03-15"', pages.build_release_detail_page(records[1]))
        listing = pages.build_releases_index_page(pages.LOCALE_BY_CODE["en"], releases=records, studio_version="1.0.2")
        self.assertEqual(listing.count('class="release-date"'), 1)
        self.assertNotIn("None", listing)

    def test_changelog_notes_do_not_claim_publication_or_downloads(self):
        records, _ = self.render_offline(12)
        newer, released, _older = records
        self.assertIsNone(newer["url"])
        self.assertIn("Newer notes", newer["body"])
        article = pages.build_release_detail_page(newer)
        self.assertNotIn('id="artifacts"', article)
        self.assertNotIn('href="#artifacts"', article)
        self.assertIn('class="wrap narrow"', article)
        self.assertNotIn("GitHub Release", releases.release_markdown(newer))
        self.assertIn(released["url"], releases.release_markdown(released))
        self.assertIn('id="artifacts"', pages.build_release_detail_page(released))
        listing = pages.build_releases_index_page(pages.LOCALE_BY_CODE["en"], releases=records, studio_version="1.0.1")
        self.assertNotIn("/releases/tag/v1.0.2", listing)
        self.assertIn("/releases/v1.0.2/", listing)
        self.assertIn(released["url"], listing)
        self.assertEqual(releases.latest_by_product(records, "1.0.1")[0]["version"], released["tag"])

    def test_live_dates_win_and_invalid_dates_can_only_fall_back_to_the_same_tag(self):
        live = [
            {**self.recorded, "publishedAt": None},
            {**self.recorded, "tag": "v1.0.2", "publishedAt": "invalid"},
        ]
        with patch.dict(os.environ, CULPRIT_FETCH_RELEASES="1"), patch.object(
            releases, "fetch_github_releases_live", return_value=live
        ):
            records = releases.load_releases(self.root)
            self.assertEqual([r["dateShort"] for r in records], [None, "2026-03-15", None])
            live[0]["publishedAt"] = "2026-04-04T00:00:00Z"
            refreshed = releases.load_releases(self.root)
            self.assertEqual(refreshed[1]["dateShort"], "2026-04-04")

    def test_no_seed_yields_no_date_on_download_tiles(self):
        tiles = releases.latest_by_product([], "1.2.3")
        self.assertEqual(tiles[0]["version"], "v1.2.3")
        self.assertEqual(tiles[0]["meta"], downloads.MAC.description)


class StudioDownloadsTests(unittest.TestCase):
    def setUp(self):
        with patch.dict(os.environ, CULPRIT_FETCH_RELEASES="0"):
            self.records = releases.load_releases(ROOT)
        self.release = next(r for r in self.records if r.get("assets") and not r.get("prerelease"))

    def test_every_locale_links_to_the_published_assets(self):
        tiles = releases.latest_by_product(self.records, "0.0.0")
        platforms = downloads.STUDIO_DOWNLOADS
        self.assertEqual([tile["href"] for tile in tiles[:-1]], [item.href for item in platforms])
        assets = {asset["name"] for asset in self.release["assets"]}
        for locale in pages.LOCALES:
            with self.subTest(locale=locale.code):
                button = pages.render_primary_download(locale, "#download")
                cards = pages.render_download_block(locale)
                self.assertIn('href="#download"', button)
                for item in platforms:
                    self.assertIn(item.filename, assets)
                    self.assertIn(f'data-download-{item.platform}="{item.href}"', button)
                    label = pages.BUNDLES[locale.code]["common"][item.label_key]
                    self.assertIn(f'data-label-{item.platform}="{pages.e(label)}"', button)
                    self.assertIn(f'href="{item.href}"', cards)
                self.assertIn(downloads.DEBIAN_PACKAGE, assets)
                self.assertIn(f'href="{downloads.DEBIAN_URL}"', cards)

    def test_a_renamed_release_asset_fails_before_publishing_stale_links(self):
        for asset in self.release["assets"]:
            if asset["name"] == downloads.DEBIAN_PACKAGE:
                asset["name"] = "renamed.deb"
        with self.assertRaisesRegex(ValueError, downloads.DEBIAN_PACKAGE):
            releases.latest_by_product(self.records, "0.0.0")


if __name__ == "__main__":
    unittest.main()
