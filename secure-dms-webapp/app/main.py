"""FastAPI HTTP layer. Thin on purpose: every authorisation decision is made in services.py.

Run with ONE worker (private keys are unwrapped into process memory at login):
    uvicorn app.main:app --host 127.0.0.1 --port 8000
Interactive API docs / demo UI: http://127.0.0.1:8000/docs
"""
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional
from urllib.parse import quote

from fastapi import Depends, FastAPI, File, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from . import config, db, services
from .errors import ServiceError


@asynccontextmanager
async def lifespan(app: FastAPI):
    config.init()
    db.init_db()
    conn = db.connect()
    try:
        services.reset_sessions(conn)
    finally:
        conn.close()
    yield


app = FastAPI(title="Secure Document Management System", version="1.0.0", lifespan=lifespan,
              description="CS3002 Information Security project. AES-256-GCM + RSA-OAEP + SHA-256 + DSA.")
bearer = HTTPBearer(auto_error=False)

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/", include_in_schema=False)
def serve_frontend():
    return FileResponse(str(FRONTEND_DIR / "index.html"))



# ------------------------------------------------------------------ plumbing
@app.exception_handler(ServiceError)
async def service_error_handler(request: Request, exc: ServiceError):
    headers = {"WWW-Authenticate": "Bearer"} if exc.status == 401 else None
    return JSONResponse(status_code=exc.status, content={"detail": exc.detail}, headers=headers)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


def get_db():
    conn = db.connect()
    try:
        yield conn
    finally:
        conn.close()


def current_session(creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer), conn=Depends(get_db)):
    if creds is None:
        raise ServiceError(401, "Not authenticated")
    return services.authenticate(conn, creds.credentials)


def ip_of(request: Request):
    return request.client.host if request.client else None


def read_upload(file: UploadFile) -> bytes:
    data = file.file.read(config.MAX_UPLOAD_BYTES + 1)     # bounded read; never trust Content-Length
    return data


class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=1, max_length=256)


class ShareRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    role: str = "viewer"
    expires_in_hours: Optional[float] = Field(default=None, gt=0, le=24 * 365)


class RevokeRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    rotate_key: bool = True


class ActiveRequest(BaseModel):
    active: bool


class PasswordChange(BaseModel):
    old_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


# ------------------------------------------------------------------ authentication
@app.post("/auth/register", status_code=201, tags=["auth"])
def register(body: Credentials, request: Request, conn=Depends(get_db)):
    """Self-registration always creates a normal 'user'. Admins are created only via scripts/create_admin.py."""
    return services.register(conn, body.username, body.password, ip=ip_of(request), role="user")


@app.post("/auth/login", tags=["auth"])
def login(body: Credentials, request: Request, conn=Depends(get_db)):
    return services.login(conn, body.username, body.password, ip=ip_of(request))


@app.post("/auth/logout", tags=["auth"])
def logout(request: Request, sess=Depends(current_session), conn=Depends(get_db)):
    services.logout(conn, sess, ip=ip_of(request))
    return {"status": "logged out"}


@app.post("/auth/change-password", tags=["auth"])
def change_password(body: PasswordChange, request: Request, sess=Depends(current_session), conn=Depends(get_db)):
    return services.change_password(conn, sess, body.old_password, body.new_password, ip=ip_of(request))


@app.get("/me", tags=["auth"])
def me(sess=Depends(current_session)):
    return {"id": sess.user_id, "username": sess.username, "role": sess.role}


@app.get("/me/audit", tags=["audit"])
def my_audit(limit: int = 100, sess=Depends(current_session), conn=Depends(get_db)):
    """Users can review their own security-relevant activity."""
    return services.my_audit(conn, sess, limit)


# ------------------------------------------------------------------ documents
@app.post("/documents", status_code=201, tags=["documents"])
def upload_document(request: Request, file: UploadFile = File(...), sess=Depends(current_session), conn=Depends(get_db)):
    return services.upload(conn, sess, file.filename, read_upload(file), ip=ip_of(request))


@app.get("/documents", tags=["documents"])
def list_documents(sess=Depends(current_session), conn=Depends(get_db)):
    return services.list_documents(conn, sess)


@app.get("/documents/{doc_id}/download", tags=["documents"])
def download_document(doc_id: str, request: Request, sess=Depends(current_session), conn=Depends(get_db)):
    r = services.download(conn, sess, doc_id, ip=ip_of(request))
    ascii_name = r["name"].encode("ascii", "replace").decode().replace('"', "_").replace("?", "_")
    headers = {"Content-Disposition": f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(r['name'])}",
               "X-Content-SHA256": r["sha256"], "X-Document-Version": str(r["version"]),
               "X-Signed-By": r["signed_by"]}
    return Response(content=r["data"], media_type="application/octet-stream", headers=headers)


@app.put("/documents/{doc_id}", tags=["documents"])
def update_document(doc_id: str, request: Request, file: UploadFile = File(...), sess=Depends(current_session), conn=Depends(get_db)):
    return services.update(conn, sess, doc_id, read_upload(file), ip=ip_of(request))


@app.delete("/documents/{doc_id}", tags=["documents"])
def delete_document(doc_id: str, request: Request, sess=Depends(current_session), conn=Depends(get_db)):
    return services.delete(conn, sess, doc_id, ip=ip_of(request))


@app.get("/documents/{doc_id}/verify", tags=["documents"])
def verify_document(doc_id: str, request: Request, sess=Depends(current_session), conn=Depends(get_db)):
    """Has this document been modified? (ciphertext SHA-256 + DSA signature + AES-GCM tag)"""
    return services.verify_document(conn, sess, doc_id, ip=ip_of(request))


# ------------------------------------------------------------------ sharing
@app.post("/documents/{doc_id}/share", tags=["sharing"])
def share_document(doc_id: str, body: ShareRequest, request: Request, sess=Depends(current_session), conn=Depends(get_db)):
    return services.share(conn, sess, doc_id, body.username, body.role, body.expires_in_hours, ip=ip_of(request))


@app.post("/documents/{doc_id}/revoke", tags=["sharing"])
def revoke_document(doc_id: str, body: RevokeRequest, request: Request, sess=Depends(current_session), conn=Depends(get_db)):
    return services.revoke(conn, sess, doc_id, body.username, body.rotate_key, ip=ip_of(request))


@app.get("/documents/{doc_id}/grants", tags=["sharing"])
def document_grants(doc_id: str, request: Request, sess=Depends(current_session), conn=Depends(get_db)):
    return services.list_grants(conn, sess, doc_id, ip=ip_of(request))


# ------------------------------------------------------------------ administration (no content access)
@app.get("/admin/users", tags=["admin"])
def admin_users(request: Request, sess=Depends(current_session), conn=Depends(get_db)):
    return services.admin_users(conn, sess, ip=ip_of(request))


@app.post("/admin/users/{user_id}/active", tags=["admin"])
def admin_set_active(user_id: str, body: ActiveRequest, request: Request, sess=Depends(current_session), conn=Depends(get_db)):
    return services.admin_set_active(conn, sess, user_id, body.active, ip=ip_of(request))


@app.get("/admin/documents", tags=["admin"])
def admin_documents(request: Request, sess=Depends(current_session), conn=Depends(get_db)):
    return services.admin_documents(conn, sess, ip=ip_of(request))


@app.delete("/admin/documents/{doc_id}", tags=["admin"])
def admin_delete_document(doc_id: str, request: Request, sess=Depends(current_session), conn=Depends(get_db)):
    return services.admin_delete_document(conn, sess, doc_id, ip=ip_of(request))


@app.get("/admin/audit", tags=["admin"])
def admin_audit(request: Request, limit: int = 100, action: Optional[str] = None, actor: Optional[str] = None,
                outcome: Optional[str] = None, sess=Depends(current_session), conn=Depends(get_db)):
    return services.admin_audit(conn, sess, limit, action, actor, outcome, ip=ip_of(request))


@app.get("/admin/audit/verify", tags=["admin"])
def admin_verify_audit(request: Request, sess=Depends(current_session), conn=Depends(get_db)):
    return services.admin_verify_audit(conn, sess, ip=ip_of(request))


@app.get("/admin/integrity-scan", tags=["admin"])
def admin_integrity_scan(request: Request, sess=Depends(current_session), conn=Depends(get_db)):
    return services.admin_integrity_scan(conn, sess, ip=ip_of(request))

#uvicorn app.main:app --reload --port 8000