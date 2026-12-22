"""WOPI REST router.

Implements the WOPI host REST endpoints under ``/wopi/files/{file_id}``:

* GET  /wopi/files/{file_id}            -> CheckFileInfo
* GET  /wopi/files/{file_id}/contents   -> GetFile
* POST /wopi/files/{file_id}/contents   -> PutFile
* POST /wopi/files/{file_id}            -> LOCK/UNLOCK/REFRESH_LOCK/GET_LOCK/
                                           PUT_RELATIVE/RENAME_FILE/DELETE via X-WOPI-Override

Authentication: every request carries ``access_token`` (query param) verified as
a short-lived HMAC token bound to the file id. Optional proof-key validation is
applied when enabled and proof headers are present.

Response codes/headers follow:
https://learn.microsoft.com/en-us/microsoft-365/cloud-storage-partner-program/rest/files
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

from app.deps import Container
from app.logging_conf import get_logger, log
from app.proof import ProofError, validate_request_proof
from app.storage import InvalidFileId
from app.tokens import TokenError, verify_token

logger = get_logger("wopi")

router = APIRouter(prefix="/wopi")


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def _container(request: Request) -> Container:
    return request.app.state.container


def _full_url(request: Request) -> str:
    """Absolute URL of the current request WITHOUT the access_token query arg.

    Per MS docs the URL used for proof signing must match what Office sent; we
    reconstruct scheme://host + path + non-token query in received order so the
    signature input is stable.
    """
    base = f"{request.url.scheme}://{request.url.netloc}{request.url.path}"
    pairs = [(k, v) for k, v in request.url.multi_items() if k.lower() != "access_token"]
    if pairs:
        qs = "&".join(f"{k}={v}" for k, v in pairs)
        return f"{base}?{qs}"
    return base


def _wopi_error(status: int, message: str, *, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse({"message": message}, status_code=status, headers=headers or {})


def _auth(request: Request, file_id: str):
    """Validate access_token (and optional proof). Returns (claims, error_response)."""
    c = _container(request)
    s = c.settings
    token = request.query_params.get("access_token", "")
    try:
        claims = verify_token(s.secret_key, token, expected_file_id=file_id)
    except TokenError as exc:
        # NEVER log the token itself.
        log(logger, 20, "token_rejected", reason=str(exc))
        return None, _wopi_error(401, "invalid access_token")

    if s.proof_enforced:
        proof = request.headers.get("X-WOPI-Proof")
        proof_old = request.headers.get("X-WOPI-ProofOld")
        ts = request.headers.get("X-WOPI-TimeStamp")
        if proof or proof_old:
            data = c.discovery.ensure_fresh()
            cur = data.proof_key if data else None
            old = data.old_proof_key if data else None
            if cur is None and old is None:
                data = c.discovery.ensure_fresh(force=True)
                cur = data.proof_key if data else None
                old = data.old_proof_key if data else None
            try:
                validate_request_proof(
                    x_wopi_proof=proof,
                    x_wopi_proof_old=proof_old,
                    x_wopi_timestamp=ts,
                    current_key=cur,
                    old_key=old,
                    access_token=token,
                    full_url=_full_url(request),
                    tolerance_minutes=s.proof_timestamp_tolerance_minutes,
                )
            except ProofError as exc:
                log(logger, 30, "proof_rejected", reason=str(exc))
                c.discovery.invalidate()
                return None, _wopi_error(401, "invalid proof signature")
    return claims, None


def _iso_z(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _edit_urls(request: Request, file_id: str) -> tuple[str, str]:
    c = _container(request)
    host = c.settings.host_base_url
    return (f"{host}/files/{file_id}/open?mode=edit", f"{host}/files/{file_id}/open?mode=view")


# --------------------------------------------------------------------------
# CheckFileInfo
# --------------------------------------------------------------------------
@router.get("/files/{file_id}")
async def check_file_info(file_id: str, request: Request):
    c = _container(request)
    claims, err = _auth(request, file_id)
    if err:
        return err
    meta = c.files.get(file_id)
    if meta is None:
        return _wopi_error(404, "file not found")

    edit_url, view_url = _edit_urls(request, file_id)
    payload = {
        "BaseFileName": meta.filename,
        "OwnerId": meta.owner_id,
        "Size": meta.size,
        "UserId": claims.user_id,
        "Version": meta.version,
        "UserCanWrite": True,
        "SupportsLocks": True,
        "SupportsGetLock": True,
        "SupportsUpdate": True,
        "SupportsRename": True,
        "SupportsExtendedLockLength": True,
        "UserCanNotWriteRelative": False,
        "LastModifiedTime": _iso_z(meta.last_modified_ms),
        "PostMessageOrigin": c.settings.oos_origin,
        "HostEditUrl": edit_url,
        "HostViewUrl": view_url,
        "CloseUrl": view_url,
        "ReadOnly": False,
        "DisablePrint": False,
        "DisableTranslation": False,
    }
    return JSONResponse(payload)


# --------------------------------------------------------------------------
# GetFile
# --------------------------------------------------------------------------
@router.get("/files/{file_id}/contents")
async def get_file(file_id: str, request: Request):
    c = _container(request)
    claims, err = _auth(request, file_id)
    if err:
        return err
    meta = c.files.get(file_id)
    if meta is None:
        return _wopi_error(404, "file not found")

    max_expected = request.headers.get("X-WOPI-MaxExpectedSize")
    if max_expected is not None:
        try:
            if meta.size > int(max_expected):
                return _wopi_error(412, "file larger than X-WOPI-MaxExpectedSize")
        except ValueError:
            pass

    try:
        data = c.files.read_bytes(file_id)
    except (InvalidFileId, FileNotFoundError):
        return _wopi_error(404, "file not found")

    headers = {
        "X-WOPI-ItemVersion": meta.version,
        "Content-Type": "application/octet-stream",
        "Accept-Ranges": "bytes",
    }
    return Response(content=data, headers=headers)


# --------------------------------------------------------------------------
# PutFile
# --------------------------------------------------------------------------
@router.post("/files/{file_id}/contents")
async def put_file(file_id: str, request: Request):
    c = _container(request)
    claims, err = _auth(request, file_id)
    if err:
        return err
    meta = c.files.get(file_id)
    if meta is None:
        return _wopi_error(404, "file not found")

    lock_header = request.headers.get("X-WOPI-Lock", "")
    override_lock = request.headers.get("X-WOPI-OverrideLock")
    current_lock = c.locks.get(file_id)

    if current_lock and override_lock != "true" and lock_header != current_lock:
        return _wopi_error(409, "lock mismatch", headers={"X-WOPI-Lock": current_lock})

    body = await request.body()
    if len(body) > c.settings.put_max_body_bytes:
        return _wopi_error(413, "payload too large")

    new_meta = c.files.write_content(file_id, body)
    log(logger, 20, "put_file_ok", file_id=file_id, size=new_meta.size, version=new_meta.version)
    return Response(status_code=200, headers={"X-WOPI-ItemVersion": new_meta.version})


# --------------------------------------------------------------------------
# Relational ops dispatched by X-WOPI-Override on POST /files/{id}
# --------------------------------------------------------------------------
@router.post("/files/{file_id}")
async def wopi_override(file_id: str, request: Request):
    c = _container(request)
    claims, err = _auth(request, file_id)
    if err:
        return err
    meta = c.files.get(file_id)
    if meta is None:
        return _wopi_error(404, "file not found")

    override = (request.headers.get("X-WOPI-Override") or "").upper()
    lock = request.headers.get("X-WOPI-Lock", "")
    old_lock = request.headers.get("X-WOPI-OldLock")

    if override == "LOCK":
        return _handle_lock(c, file_id, lock, old_lock)
    if override == "UNLOCK":
        return _handle_unlock(c, file_id, lock)
    if override == "REFRESH_LOCK":
        return _handle_refresh(c, file_id, lock)
    if override == "GET_LOCK":
        return _handle_get_lock(c, file_id, lock)
    if override == "PUT_RELATIVE":
        return _handle_put_relative(request, c, file_id, lock)
    if override == "RENAME_FILE":
        return _handle_rename(request, c, file_id, lock)
    if override == "DELETE":
        return _handle_delete(c, file_id, lock)
    return _wopi_error(400, f"unsupported X-WOPI-Override: {override!r}")


def _lock_too_long(c: Container, lock: str) -> bool:
    return len(lock.encode("utf-8")) > c.settings.max_lock_bytes


def _handle_lock(c: Container, file_id: str, lock: str, old_lock: str | None) -> Response:
    if _lock_too_long(c, lock):
        return _wopi_error(500, "X-WOPI-Lock exceeds supported length")
    result = c.locks.lock(file_id, lock, old_lock)
    if not result.ok:
        return _wopi_error(409, "lock conflict", headers={"X-WOPI-Lock": result.current_lock})
    return Response(status_code=200, headers={"X-WOPI-Lock": result.new_lock})


def _handle_unlock(c: Container, file_id: str, lock: str) -> Response:
    result = c.locks.unlock(file_id, lock)
    if not result.ok:
        return _wopi_error(409, "lock conflict", headers={"X-WOPI-Lock": result.current_lock})
    return Response(status_code=200)


def _handle_refresh(c: Container, file_id: str, lock: str) -> Response:
    current = c.locks.get(file_id)
    if current != "" and current != lock:
        return _wopi_error(409, "lock conflict", headers={"X-WOPI-Lock": current})
    c.locks.refresh(file_id)
    return Response(status_code=200)


def _handle_get_lock(c: Container, file_id: str, lock: str) -> Response:
    current = c.locks.get(file_id)
    if current != "" and current != lock:
        return _wopi_error(409, "lock conflict", headers={"X-WOPI-Lock": current})
    return Response(status_code=200, headers={"X-WOPI-Lock": current})


def _unique_target_name(c: Container, target: str) -> str:
    existing = {m.filename.lower() for m in c.files.list_files()}
    if target.lower() not in existing:
        return target
    base, ext = os.path.splitext(target)
    i = 1
    while True:
        cand = f"{base}({i}){ext}"
        if cand.lower() not in existing:
            return cand
        i += 1


def _handle_put_relative(
    request: Request, c: Container, source_id: str, lock: str
) -> Response:
    suggested = request.headers.get("X-WOPI-SuggestedTarget")
    relative = request.headers.get("X-WOPI-RelativeTarget")
    overwrite_rel = request.headers.get("X-WOPI-OverwriteRelativeTarget") == "true"
    ignore_rel = request.headers.get("X-WOPI-IgnoreRelativeTarget") == "true"

    src = c.files.get(source_id)
    dotted = False
    if relative:
        rel_name = relative.lstrip("\\/")
        matches = [m for m in c.files.list_files() if m.filename.lower() == rel_name.lower()]
        if matches and not overwrite_rel and not ignore_rel:
            return _wopi_error(
                409, "relative target exists",
                headers={"X-WOPI-RelativeTarget": relative, "X-WOPI-Override": "PUT_RELATIVE"},
            )
        target_name = rel_name
    elif suggested:
        if suggested.startswith("."):
            dotted = True
            target_name = f"{src.base_name}{suggested}" if src else f"document{suggested}"
        else:
            target_name = suggested
    else:
        target_name = src.filename if src else "copy.docx"

    target_name = _unique_target_name(c, target_name)
    content = c.files.read_bytes(source_id)
    new_meta = c.files.add(filename=target_name, content=content, owner_id=c.settings.owner_id)

    edit_url, view_url = _edit_urls(request, new_meta.file_id)
    host = c.settings.host_base_url
    name_out = ("." + new_meta.ext) if dotted else new_meta.filename
    body = {
        "Name": name_out,
        "Url": f"{host}/wopi/files/{new_meta.file_id}",
        "HostViewUrl": view_url,
        "HostEditUrl": edit_url,
    }
    return JSONResponse(body, status_code=200, headers={"X-WOPI-ItemVersion": new_meta.version})


def _handle_rename(request: Request, c: Container, file_id: str, lock: str) -> Response:
    requested = request.headers.get("X-WOPI-RequestedName")
    if not requested:
        return _wopi_error(400, "missing X-WOPI-RequestedName")
    current = c.locks.get(file_id)
    if current != "" and current != lock:
        return _wopi_error(409, "lock conflict", headers={"X-WOPI-Lock": current})

    # If the requested name already belongs to another file -> conflict per spec.
    target = os.path.basename(requested)
    base, ext = os.path.splitext(target)
    matches = [m for m in c.files.list_files()
               if m.file_id != file_id and m.filename.lower() == target.lower()]
    if matches:
        return _wopi_error(
            409, "rename target exists",
            headers={"X-WOPI-Override": "RENAME_FILE", "X-WOPI-RequestedName": requested},
        )
    new_meta = c.files.rename(file_id, target)
    name_out = "." + new_meta.ext if requested.startswith(".") else new_meta.filename
    return JSONResponse({"Name": name_out}, status_code=200,
                        headers={"X-WOPI-ItemVersion": new_meta.version})


def _handle_delete(c: Container, file_id: str, lock: str) -> Response:
    current = c.locks.get(file_id)
    if current != "" and current != lock:
        return _wopi_error(409, "lock conflict", headers={"X-WOPI-Lock": current})
    c.files.delete(file_id)
    c.locks.force_clear(file_id)
    return Response(status_code=200)
