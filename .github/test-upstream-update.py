"""Regression tests for the upstream channels and failed image resolution."""

import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch


UPDATER = runpy.run_path(Path(__file__).with_name("propose-upstream-update.py"))


class UpstreamUpdateTest(unittest.TestCase):
    def test_release_channels(self):
        cases = [
            ("haproxy", "3.2.9", "3.2.9\n3.2.10\n3.2.11-rc1\n3.3.8\n", "3.2.10"),
            ("vector", "0.63.0", "0.64.0-debian\n0.65.0-alpine\n0.66.0-rc1-debian\n", "0.64.0"),
            ("tailscale", "1.104.7", b'{"Version":"1.108.0","ContainersVersion":"1.106.6"}', "1.106.6"),
        ]
        for slug, current, response, wanted in cases:
            with self.subTest(slug=slug), patch("subprocess.check_output", return_value=response):
                self.assertEqual(UPDATER["upstream_version"](slug, "registry/image", current), wanted)

    def test_image_lookup_failure_leaves_the_catalog_untouched(self):
        with tempfile.TemporaryDirectory() as directory:
            start = Path.cwd()
            os.chdir(directory)
            try:
                path = Path("haproxy/manifest.json")
                path.parent.mkdir()
                original = json.dumps({
                    "application": {"name": "HAProxy", "version": "3.2.9"},
                    "version": "0.1.1",
                    "runtime": {"image": "docker.io/library/haproxy@sha256:" + "a" * 64, "imageTag": "3.2.9"},
                })
                path.write_text(original, encoding="utf-8")
                failures = [
                    (subprocess.CalledProcessError(1, ["oras"]), subprocess.CalledProcessError),
                    (b'{"digest":"sha512:invalid"}', ValueError),
                ]
                for response, error in failures:
                    with self.subTest(error=error), patch("subprocess.check_output", side_effect=["3.2.10", response]):
                        with self.assertRaises(error):
                            UPDATER["propose"]("haproxy")
                        self.assertEqual(path.read_text(encoding="utf-8"), original)
                        self.assertFalse(path.with_name("CHANGELOG.md").exists())
            finally:
                os.chdir(start)


if __name__ == "__main__":
    unittest.main()
