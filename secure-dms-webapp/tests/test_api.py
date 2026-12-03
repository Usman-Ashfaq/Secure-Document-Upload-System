"""HTTP-level smoke test through FastAPI's TestClient (needs fastapi + httpx installed)."""
import os
import shutil
import tempfile
import unittest

try:
    from fastapi.testclient import TestClient
    HAVE = True
except Exception:          # pragma: no cover
    HAVE = False

PW = "Correct-Horse-9!"


@unittest.skipUnless(HAVE, "fastapi/httpx not installed")
class ApiSmoke(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="dms-api-")
        os.environ["DMS_DATA_DIR"] = self.tmp
        os.environ["DMS_PBKDF2_ITERS"] = "2000"
        from app import audit
        audit._server_key = None
        from app.main import app
        self.client_cm = TestClient(app)
        self.client = self.client_cm.__enter__()

    def tearDown(self):
        self.client_cm.__exit__(None, None, None)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _user(self, name):
        self.assertEqual(self.client.post("/auth/register", json={"username": name, "password": PW}).status_code, 201)
        tok = self.client.post("/auth/login", json={"username": name, "password": PW}).json()["access_token"]
        return {"Authorization": f"Bearer {tok}"}

    def test_flow_idor_share_revoke(self):
        a, m, b = self._user("alice"), self._user("mallory"), self._user("bobby")
        r = self.client.post("/documents", headers=a, files={"file": ("plan.txt", b"top secret")})
        self.assertEqual(r.status_code, 201)
        doc = r.json()["id"]
        self.assertEqual(self.client.get(f"/documents/{doc}/download", headers=a).content, b"top secret")
        self.assertEqual(self.client.get(f"/documents/{doc}/download", headers=m).status_code, 404)   # IDOR
        self.assertEqual(self.client.get(f"/documents/{doc[:-1]}0/download", headers=m).status_code, 404)
        self.assertEqual(self.client.get(f"/documents/{doc}/download").status_code, 401)               # no token
        self.assertEqual(self.client.get("/admin/users", headers=m).status_code, 403)                  # privilege
        self.assertEqual(self.client.post(f"/documents/{doc}/share", headers=a, json={"username": "bobby"}).status_code, 200)
        self.assertEqual(self.client.get(f"/documents/{doc}/download", headers=b).status_code, 200)
        self.assertEqual(self.client.delete(f"/documents/{doc}", headers=b).status_code, 403)          # viewer
        self.assertEqual(self.client.post(f"/documents/{doc}/revoke", headers=a, json={"username": "bobby"}).status_code, 200)
        self.assertEqual(self.client.get(f"/documents/{doc}/download", headers=b).status_code, 404)    # revoked
        self.assertTrue(self.client.get(f"/documents/{doc}/verify", headers=a).json()["intact"])


if __name__ == "__main__":
    unittest.main()
