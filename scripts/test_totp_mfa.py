#!/usr/bin/env python3
"""Unit test untuk modul TOTP MFA, recovery codes, enkripsi secret, dan lifecycle DB di fleet-monitor.py."""

import base64
import importlib.util
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.server import ThreadingHTTPServer
from pathlib import Path

_TEST_DIR = tempfile.TemporaryDirectory()
os.environ["FLEET_EVENTS_DB"] = os.path.join(_TEST_DIR.name, "test-mfa.db")
os.environ["FLEET_COMMAND_TOKEN"] = "test-command-token-mfa-1234567890"
os.environ["SOAR_SETTINGS_ENCRYPTION_KEY"] = "test-soar-encryption-key-for-mfa-tests-2026"
os.environ["FLEET_BOOTSTRAP_ADMIN_EMAIL"] = "admin@example.com"
os.environ["FLEET_BOOTSTRAP_ADMIN_PASSWORD"] = "BootstrapAdmin2026!"

from fleet import totp  # noqa: E402

MODULE_PATH = Path(__file__).with_name("fleet-monitor.py")
SPEC = importlib.util.spec_from_file_location("fleet_monitor_mfa", MODULE_PATH)
assert SPEC and SPEC.loader
fm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fm)


class TestTotpPrimitives(unittest.TestCase):
    def test_01_rfc6238_vector_sha1(self):
        # RFC 6238 Appendix B test secret ASCII "12345678901234567890"
        rfc_secret = base64.b32encode(b"12345678901234567890").decode("ascii")
        # Pada t=59 (step=1), nilai TOTP SHA1 8-digit adalah 94287082 -> 6-digit = 287082
        self.assertEqual(totp.totp_code_for_step(rfc_secret, 1, digits=6), "287082")
        ok, step = totp.verify_totp_code(rfc_secret, "287082", now=59)
        self.assertTrue(ok)
        self.assertEqual(step, 1)

    def test_02_anti_replay_and_window(self):
        secret = totp.generate_totp_secret()
        now = 1_760_000_015.0  # step = 58666667
        step = int(now // 30)
        code = totp.totp_code_for_step(secret, step)

        ok, matched = totp.verify_totp_code(secret, code, now=now)
        self.assertTrue(ok)
        self.assertEqual(matched, step)

        # Replay pada time-step sama wajib ditolak
        ok_replay, _ = totp.verify_totp_code(secret, code, now=now, last_step=step)
        self.assertFalse(ok_replay)

        # Toleransi window -1 (30 detik sebelumnya) tetap diterima bila belum dipakai
        prev_code = totp.totp_code_for_step(secret, step - 1)
        ok_prev, prev_step = totp.verify_totp_code(secret, prev_code, now=now)
        self.assertTrue(ok_prev)
        self.assertEqual(prev_step, step - 1)

    def test_03_recovery_codes_one_time_use(self):
        codes = totp.generate_recovery_codes(count=8)
        self.assertEqual(len(codes), 8)
        hashes = totp.hash_recovery_codes(codes)
        self.assertTrue(all(h.startswith("sha256$") for h in hashes))

        # Terima input huruf kecil tanpa tanda hubung
        ok, remaining = totp.verify_and_consume_recovery_code(
            hashes, codes[0].replace("-", "").lower()
        )
        self.assertTrue(ok)
        self.assertEqual(len(remaining), 7)

        # Kode yang sama tidak bisa dipakai ulang
        ok_again, remaining_2 = totp.verify_and_consume_recovery_code(remaining, codes[0])
        self.assertFalse(ok_again)
        self.assertEqual(len(remaining_2), 7)

    def test_04_otpauth_uri_format(self):
        uri = totp.build_otpauth_uri("JBSWY3DPEHPK3PXP", "admin@example.com", "SOAR Console")
        self.assertTrue(uri.startswith("otpauth://totp/SOAR%20Console:admin%40example.com?"))
        self.assertIn("secret=JBSWY3DPEHPK3PXP", uri)
        self.assertIn("digits=6", uri)
        self.assertIn("period=30", uri)


class TestFleetMonitorMfaLifecycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fm._event_store_init()
        fm._user_create(
            username="mfa_analyst",
            password="AnalystMfaPass2026!",
            role="analyst",
            email="mfa.analyst@example.com",
            name="MFA Analyst",
        )

    def test_01_setup_encrypted_at_rest_and_login_flow(self):
        # Status awal nonaktif
        st0 = fm._user_mfa_status(username="mfa_analyst")
        self.assertTrue(st0["exists"])
        self.assertFalse(st0["totp_enabled"])

        # Mulai setup
        started = fm._user_mfa_setup_start(username="mfa_analyst")
        secret = started["secret"]
        self.assertTrue(started["otpauth_uri"].startswith("otpauth://totp/"))

        # Kode salah ditolak dan tidak mengaktifkan MFA
        with self.assertRaises(ValueError):
            fm._user_mfa_setup_confirm(username="mfa_analyst", code="000000")
        self.assertFalse(fm._user_mfa_status(username="mfa_analyst")["totp_enabled"])

        # Kode benar mengaktifkan MFA + menghasilkan 8 recovery codes
        now = 1_760_000_000.0
        code1 = totp.totp_code_for_step(secret, int(now // 30))
        confirmed = fm._user_mfa_setup_confirm(username="mfa_analyst", code=code1, now=now)
        self.assertTrue(confirmed["enabled"])
        self.assertEqual(len(confirmed["recovery_codes"]), 8)

        # Pastikan secret tersimpan terenkripsi enc:v1:... di SQLite
        with closing(fm._db()) as conn:
            row = conn.execute(
                "SELECT totp_secret_enc, totp_pending_secret_enc FROM users WHERE username = ?",
                ("mfa_analyst",),
            ).fetchone()
        self.assertIsNotNone(row)
        self.assertTrue(str(row[0]).startswith("enc:v1:"))
        self.assertIsNone(row[1])

        # _user_authenticate sekarang mengembalikan totp_enabled=True
        auth_user = fm._user_authenticate("mfa_analyst", "AnalystMfaPass2026!")
        self.assertIsNotNone(auth_user)
        self.assertTrue(auth_user["totp_enabled"])

        # Verifikasi step-2 pada step berikutnya berhasil dan menolak replay pada step sama
        later = now + 60.0
        code2 = totp.totp_code_for_step(secret, int(later // 30))
        ok, payload, err = fm._user_mfa_verify(
            username="mfa_analyst", code=code2, complete_login=True, now=later
        )
        self.assertTrue(ok, err)
        self.assertEqual(payload["method"], "totp")

        ok_replay, _, _ = fm._user_mfa_verify(
            username="mfa_analyst", code=code2, complete_login=True, now=later
        )
        self.assertFalse(ok_replay)

        # Verifikasi via recovery code mengonsumsi 1 kode
        rc = confirmed["recovery_codes"][0]
        ok_rc, rc_payload, rc_err = fm._user_mfa_verify(
            username="mfa_analyst", code=rc, complete_login=True, now=later + 30.0
        )
        self.assertTrue(ok_rc, rc_err)
        self.assertEqual(rc_payload["method"], "recovery")
        self.assertEqual(rc_payload["recovery_remaining"], 7)

        # Regenerasi recovery code di step baru
        regen_time = later + 60.0
        regen_code = totp.totp_code_for_step(secret, int(regen_time // 30))
        regen = fm._user_mfa_regenerate_recovery(
            username="mfa_analyst", code=regen_code, now=regen_time
        )
        self.assertEqual(len(regen["recovery_codes"]), 8)
        self.assertEqual(regen["recovery_remaining"], 8)

        # Admin reset MFA menonaktifkan tanpa butuh kode user
        user_row = fm._user_by_email("mfa.analyst@example.com")
        self.assertTrue(user_row["totp_enabled"])
        reset_res = fm._user_mfa_disable(user_id=user_row["id"], admin_override=True)
        self.assertTrue(reset_res["disabled"])
        self.assertFalse(fm._user_mfa_status(username="mfa_analyst")["totp_enabled"])

    def test_02_http_auth_login_requires_bearer_and_mfa_setup_rate_limited(self):
        fm._user_create(
            username="mfa_http_user",
            password="HttpMfaPass2026!",
            role="analyst",
            email="mfa.http@example.com",
            name="HTTP MFA User",
        )
        started = fm._user_mfa_setup_start(username="mfa_http_user")
        code = totp.totp_code_for_step(started["secret"], int(__import__("time").time() // 30))
        fm._user_mfa_setup_confirm(username="mfa_http_user", code=code)

        server = ThreadingHTTPServer(("127.0.0.1", 0), fm.Handler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            def post(path, payload, auth=True):
                headers = {"Content-Type": "application/json"}
                if auth:
                    headers["Authorization"] = f"Bearer {fm.FLEET_COMMAND_TOKEN}"
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}{path}",
                    data=json.dumps(payload).encode("utf-8"),
                    headers=headers,
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as he:
                    return he.code, json.loads(he.read().decode("utf-8"))

            st_unauth, _ = post(
                "/api/auth/login",
                {"username": "mfa_http_user", "password": "HttpMfaPass2026!"},
                auth=False,
            )
            self.assertEqual(st_unauth, 401)

            st_ok, body_ok = post(
                "/api/auth/login",
                {"username": "mfa_http_user", "password": "HttpMfaPass2026!"},
                auth=True,
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(body_ok["mfa_required"])

            for _ in range(10):
                st_fail, _ = post(
                    "/api/auth/mfa/setup",
                    {
                        "action": "disable",
                        "username": "mfa_http_user",
                        "code": "000000",
                        "actor_ip": "198.51.100.88",
                    },
                    auth=True,
                )
                self.assertEqual(st_fail, 400)

            st_rl, _ = post(
                "/api/auth/mfa/setup",
                {
                    "action": "disable",
                    "username": "mfa_http_user",
                    "code": "000000",
                    "actor_ip": "198.51.100.88",
                },
                auth=True,
            )
            self.assertEqual(st_rl, 429)
        finally:
            server.shutdown()
            server.server_close()

    def test_03_concurrent_recovery_code_single_use(self):
        fm._user_create(
            username="mfa_race_user",
            password="RaceMfaPass2026!",
            role="analyst",
            email="mfa.race@example.com",
            name="Race MFA User",
        )
        started = fm._user_mfa_setup_start(username="mfa_race_user")
        code = totp.totp_code_for_step(started["secret"], int(__import__("time").time() // 30))
        confirmed = fm._user_mfa_setup_confirm(username="mfa_race_user", code=code)
        rc = confirmed["recovery_codes"][0]

        def attempt(_):
            ok, _, _ = fm._user_mfa_verify(username="mfa_race_user", code=rc)
            return ok

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(attempt, range(4)))
        self.assertEqual(sum(1 for r in results if r), 1)


if __name__ == "__main__":
    unittest.main()
