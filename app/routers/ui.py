"""UI router: file list, upload, and the iframe open page.

Serves:
  * GET  /                     -> file list + upload form (simple demo UI)
  * POST /upload               -> add a docx/xlsx/pptx to storage
  * GET  /files/{id}/open      -> auto-submitting form_post into the OOS iframe
The frame URL is taken from discovery (never hardcoded).
"""

from __future__ import annotations

import os
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from app.deps import Container
from app.discovery import substitute_placeholders
from app.logging_conf import get_logger, log
from app.tokens import create_token

logger = get_logger("ui")

router = APIRouter()

_ALLOWED_EXT = {"docx", "xlsx", "pptx"}


def _container(request: Request) -> Container:
    return request.app.state.container


def _wopisrc(request: Request, file_id: str) -> str:
    c = _container(request)
    absolute = f"{c.settings.host_base_url}/wopi/files/{file_id}"
    return quote(absolute, safe="")


@router.get("/", response_class=HTMLResponse)
async def index(request: Request):
    c = _container(request)
    files = c.files.list_files()
    from fastapi.templating import Jinja2Templates

    templates = Jinja2Templates(directory=c.settings.templates_dir)
    return templates.TemplateResponse(
        "index.html",
        {"request": request, "files": files, "allowed": sorted(_ALLOWED_EXT)},
    )


@router.post("/upload")
async def upload(request: Request):
    c = _container(request)
    form = await request.form()
    upload = form.get("file")
    if upload is None or not hasattr(upload, "read"):
        return HTMLResponse("<h1>No file</h1>", status_code=400)
    content = await upload.read()
    filename = getattr(upload, "filename", "document.docx")
    ext = os.path.splitext(filename)[1].lstrip(".").lower()
    if ext not in _ALLOWED_EXT:
        return HTMLResponse(
            f"<h1>Unsupported type .{ext}</h1><p>Allowed: {', '.join(sorted(_ALLOWED_EXT))}</p>",
            status_code=400,
        )
    if len(content) > c.settings.max_file_size_bytes:
        return HTMLResponse("<h1>File too large</h1>", status_code=413)
    meta = c.files.add(filename=filename, content=content, owner_id=c.settings.owner_id)
    log(logger, 20, "uploaded", file_id=meta.file_id, name=meta.filename, size=meta.size)
    return RedirectResponse(url=f"/files/{meta.file_id}/open?mode=view", status_code=303)


def _resolve_frame_url(request: Request, ext: str, mode: str) -> tuple[str | None, str]:
    """Return (frame_url_without_wopisrc, error_message)."""
    c = _container(request)
    data = c.discovery.ensure_fresh()
    if data is None:
        return None, "Discovery document unavailable. Check OOS_DISCOVERY_URL and TLS trust."
    wanted = "Edit" if mode == "edit" else "View"
    action = data.best_action(ext, wanted)
    if action is None or not action.url_src:
        # Fallback to View if Edit missing.
        action = data.best_action(ext, "View")
    if action is None:
        return None, f"No OOS action found for extension '{ext}' in discovery."
    url = substitute_placeholders(
        action.url_src,
        ui_llcc=c.settings.ui_llcc,
        dc_llcc=c.settings.dc_llcc,
        disable_chat=c.settings.disable_chat,
    )
    return url, ""


@router.get("/files/{file_id}/open", response_class=HTMLResponse)
async def open_file(file_id: str, request: Request, mode: str = "view", user: str = "guest"):
    c = _container(request)
    meta = c.files.get(file_id)
    if meta is None:
        return HTMLResponse("<h1>File not found</h1>", status_code=404)

    token = create_token(c.settings.secret_key, file_id, user, c.settings.token_ttl_seconds)
    frame_url, err = _resolve_frame_url(request, meta.ext, mode)
    if frame_url is None:
        from fastapi.templating import Jinja2Templates

        templates = Jinja2Templates(directory=c.settings.templates_dir)
        return templates.TemplateResponse(
            "open.html",
            {"request": request, "error": err, "meta": meta},
            status_code=503,
        )

    sep = "&" if "?" in frame_url else "?"
    src = f"{frame_url}{sep}WOPISrc={_wopisrc(request, file_id)}"

    from fastapi.templating import Jinja2Templates

    templates = Jinja2Templates(directory=c.settings.templates_dir)
    oos_origin = c.settings.oos_origin
    return templates.TemplateResponse(
        "open.html",
        {
            "request": request,
            "meta": meta,
            "mode": mode,
            "src": src,
            "access_token": token,
            "access_token_ttl": int((token and _ttl_ms(c, token)) or 0),
            "oos_origin": oos_origin,
            "error": None,
        },
    )


def _ttl_ms(c: Container, token: str) -> int:
    # Decode expiry without re-verifying signature (already created here).
    from app.tokens import verify_token

    try:
        claims = verify_token(c.settings.secret_key, token)
        return claims.ttl_ms
    except Exception:
        return int((os.times()[4] + c.settings.token_ttl_seconds) * 1000)


@router.get("/health")
async def health(request: Request):
    c = _container(request)
    data = c.discovery.data
    return JSONResponse(
        {
            "status": "ok",
            "discovery_cached": data is not None,
            "proof_keys_present": bool(data and (data.proof_key or data.old_proof_key)),
            "files": len(c.files.list_files()),
        }
    )
