"""Tests for foxkey's TOTP and vault code. Run with: python -m unittest discover -s tests"""
import base64
import os
import stat
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import storage, totp  # noqa: E402

SECRETS = {
    "SHA1": b"12345678901234567890",
    "SHA256": b"12345678901234567890123456789012",
    "SHA512": b"1234567890123456789012345678901234567890123456789012345678901234",
}
# RFC 6238 appendix B: time -> (SHA1, SHA256, SHA512), 8 digits.
RFC6238 = {
    59: ("94287082", "46119246", "90693936"),
    1111111109: ("07081804", "68084774", "25091201"),
    1111111111: ("14050471", "67062674", "99943326"),
    1234567890: ("89005924", "91819424", "93441116"),
    2000000000: ("69279037", "90698825", "38618901"),
    20000000000: ("65353130", "77737706", "47863826"),
}
B32 = base64.b32encode(SECRETS["SHA1"]).decode()
POSIX = os.name == "posix"


class TotpTests(unittest.TestCase):
    def test_rfc4226_hotp_vectors(self):
        expected = ["755224", "287082", "359152", "969429", "338314",
                    "254676", "287922", "162583", "399871", "520489"]
        got = [totp.hotp(SECRETS["SHA1"], counter, 6) for counter in range(10)]
        self.assertEqual(got, expected)

    def test_rfc6238_totp_vectors(self):
        for moment, expected in RFC6238.items():
            for algorithm, want in zip(("SHA1", "SHA256", "SHA512"), expected):
                secret = base64.b32encode(SECRETS[algorithm]).decode()
                with mock.patch.object(totp.time, "time", return_value=moment):
                    self.assertEqual(totp.generate_totp(secret, 30, 8, algorithm), want,
                                     f"{algorithm} at {moment}")

    def test_secret_with_hyphens_and_spaces_matches_plain_secret(self):
        grouped = "-".join(B32[i:i + 4] for i in range(0, len(B32), 4))
        spaced = " ".join(B32[i:i + 4] for i in range(0, len(B32), 4))
        with mock.patch.object(totp.time, "time", return_value=59):
            plain = totp.generate_totp(B32, 30, 8)
            self.assertEqual(totp.generate_totp(grouped, 30, 8), plain)
            self.assertEqual(totp.generate_totp(spaced, 30, 8), plain)
            self.assertEqual(totp.generate_totp(grouped.lower(), 30, 8), plain)

    def test_unsupported_algorithm_is_rejected(self):
        with self.assertRaises(ValueError):
            totp.hotp(b"key", 0, 6, "MD5")


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name) / ".foxkey"
        self.path = self.dir / "vault.enc"
        patcher = mock.patch.object(storage, "VAULT_PATH", self.path)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.vault = storage.Vault()
        self.vault.entries = {"github": {"secret": B32}, "aws": {"secret": B32, "digits": 8}}

    def test_round_trip_and_wrong_password(self):
        self.vault.save("correct horse")
        loaded = storage.Vault()
        self.assertTrue(loaded.load("correct horse"))
        self.assertEqual(loaded.entries, self.vault.entries)
        self.assertFalse(storage.Vault().load("wrong"))

    def test_every_save_uses_a_fresh_salt_and_ciphertext(self):
        self.vault.save("pw")
        first = self.path.read_bytes()
        self.vault.save("pw")
        second = self.path.read_bytes()
        self.assertNotEqual(first[:16], second[:16])
        self.assertNotEqual(first, second)

    @unittest.skipUnless(POSIX, "POSIX permissions")
    def test_permissions_are_tightened(self):
        self.dir.mkdir()
        os.chmod(self.dir, 0o755)
        self.vault.save("pw")
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.dir).st_mode), 0o700)

    def test_failed_save_leaves_the_existing_vault_intact(self):
        self.vault.save("pw")
        before = self.path.read_bytes()
        self.vault.entries["new"] = {"secret": B32}
        for name in ("fsync", "replace"):
            with mock.patch.object(os, name, side_effect=OSError("injected")):
                with self.assertRaises(OSError):
                    self.vault.save("pw")
            self.assertEqual(self.path.read_bytes(), before, name)
            self.assertEqual([p.name for p in self.dir.iterdir()], ["vault.enc"], name)
        self.assertTrue(storage.Vault().load("pw"))

    @unittest.skipUnless(POSIX, "symlinks")
    def test_a_symlinked_vault_stays_a_symlink_and_the_target_is_updated(self):
        self.dir.mkdir()
        target = Path(self.tmp.name) / "synced" / "vault.enc"
        target.parent.mkdir()
        self.path.symlink_to(target)
        self.vault.save("pw")
        self.assertTrue(self.path.is_symlink())
        self.assertTrue(target.exists())
        reloaded = storage.Vault()
        self.assertTrue(reloaded.load("pw"))
        self.assertEqual(reloaded.entries, self.vault.entries)

    def test_tampered_ciphertext_is_rejected(self):
        self.vault.save("pw")
        data = bytearray(self.path.read_bytes())
        data[-1] ^= 1
        self.path.write_bytes(bytes(data))
        self.assertFalse(storage.Vault().load("pw"))

    def test_tampered_header_is_rejected(self):
        self.vault.save("pw")
        data = bytearray(self.path.read_bytes())
        # Header starts right after 16-byte salt + 4-byte length prefix.
        data[22] ^= 1
        self.path.write_bytes(bytes(data))
        self.assertFalse(storage.Vault().load("pw"))

    def test_legacy_unauthenticated_header_vault_still_loads(self):
        import json
        from core import crypto

        key, salt = crypto.derive_key("pw", None)
        header_bytes = json.dumps(list(self.vault.entries.keys())).encode("utf-8")
        header_len_bytes = struct.pack(">I", len(header_bytes))
        encrypted_data = crypto.encrypt(json.dumps(self.vault.entries).encode("utf-8"), key, aad=None)
        self.dir.mkdir()
        self.path.write_bytes(salt + header_len_bytes + header_bytes + encrypted_data)

        loaded = storage.Vault()
        self.assertTrue(loaded.load("pw"))
        self.assertEqual(loaded.entries, self.vault.entries)

    def test_corrupt_files_raise_a_clean_error(self):
        self.dir.mkdir()
        for data in (b"abc", bytes(16) + struct.pack(">I", 10 ** 6) + b"x"):
            self.path.write_bytes(data)
            with self.assertRaises(ValueError):
                storage.Vault().load("pw")


if __name__ == "__main__":
    unittest.main()
