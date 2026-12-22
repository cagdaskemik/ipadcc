"""Downloads: only the exact version with the registry's hash gets into the cache. No network, no toolchain."""
import contextlib
import io
import os
import shutil
import tarfile
import tempfile
import unittest
from unittest import mock

from tests.delivery.fixture import VERSION, Registry, tarball
from tools.delivery import fetch


class Fetch(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.t = tmp.name
        self.tgz, self.cache = f"{self.t}/claude.tgz", f"{self.t}/cache"
        self.registry = Registry(tarball(self.tgz, b"original"))
        self.addCleanup(self.registry.stop)
        patch = mock.patch.object(fetch, "REGISTRY", self.registry.url)
        patch.start()
        self.addCleanup(patch.stop)

    def get(self):
        return fetch.get(VERSION, self.cache, self.tgz)

    def refused(self, code):
        with self.assertRaises(fetch.Fail) as e:
            self.get()
        self.assertEqual(e.exception.code, code)

    def test_good(self):
        self.assertEqual(self.get()["size"], 8)
        with mock.patch.object(fetch, "safe_extract_claude", side_effect=AssertionError("cache not used")):
            self.get()

    def test_inexact_version(self):
        with self.assertRaises(fetch.Fail):
            fetch.meta("2.1")
        with self.assertRaises(fetch.Fail):
            fetch.meta("2.1.3\n")

    def test_wrong_hash_leaves_nothing(self):
        self.registry.integrity = "sha512-AAAA"
        self.refused(2)
        self.assertEqual(os.listdir(self.cache), [])

    def test_wrong_identity(self):
        self.registry.integrity = tarball(self.tgz, b"original", version="1.0.0")
        self.refused(2)

    def test_damaged_cache_is_fetched_again(self):
        self.get()
        claude, record = (f"{self.cache}/{VERSION}/{n}" for n in ("claude", "meta.json"))
        for damage in (lambda: os.unlink(claude), lambda: open(claude, "w").close(),
                       lambda: os.unlink(record), lambda: open(record, "w").close()):
            damage()
            self.get()
            with open(claude, "rb") as f:
                self.assertEqual(f.read(), b"original")

    def test_registry_changed_its_mind(self):
        self.get()
        self.registry.integrity = "sha512-AAAA"
        self.refused(2)

    def test_tested_version(self):
        """A tested version with other bytes is refused, even when the registry and the cache agree on them."""
        with mock.patch.dict(fetch.TESTED, {VERSION: self.registry.integrity}):
            self.get()
        with mock.patch.dict(fetch.TESTED, {VERSION: "sha512-AAAA"}):
            self.refused(2)
            shutil.rmtree(self.cache)
            self.refused(2)
        self.assertFalse(os.path.exists(self.cache))

    def test_other_version_is_mentioned(self):
        for tested, said in (({}, f"fetch: {VERSION} is not a tested version\n"), ({VERSION: self.registry.integrity}, "")):
            err = io.StringIO()
            with mock.patch.dict(fetch.TESTED, tested), contextlib.redirect_stderr(err):
                self.get()
            self.assertEqual(err.getvalue(), said)

    def test_unsafe_archives(self):
        def entry(name, **kw):
            info = tarfile.TarInfo(name)
            info.size = 1
            for k, v in kw.items():
                setattr(info, k, v)
            return info
        good = "package/claude"
        for case, entries in {
                "symlink": [entry(good, type=tarfile.SYMTYPE, linkname="/etc/passwd", size=0)],
                "traversal": [entry("package/../../evil")], "absolute": [entry("/tmp/evil")],
                "twice": [entry(good), entry(good)], "absent": [entry("package/other")]}.items():
            with self.subTest(case), tempfile.TemporaryDirectory(dir=self.t) as out:
                with tarfile.open(f"{out}/x.tgz", "w:gz") as t:
                    for e in entries:
                        t.addfile(e, io.BytesIO(b"x") if e.size else None)
                with self.assertRaises(fetch.Fail) as e:
                    fetch.safe_extract_claude(f"{out}/x.tgz", out)
                self.assertEqual(e.exception.code, 3)


if __name__ == "__main__":
    unittest.main()
