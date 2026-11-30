from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from app.collectors.base import SOURCE_TYPES
from app.collectors.detect import UnsupportedFile, detect_source_type, evtx_to_xml, is_evtx
from app.config import get_settings
from app.database.connection import get_session
from app.services.ingestion import import_logs

router = APIRouter(prefix="/api/imports", tags=["imports"])


@router.post("")
async def create_import(file: UploadFile = File(...), source_type: str = Form("auto"),
                        session: Session = Depends(get_session)):
    if source_type != "auto" and source_type not in SOURCE_TYPES:
        raise HTTPException(422, f"source_type must be auto or one of: {', '.join(SOURCE_TYPES)}")
    limit = get_settings().max_upload_bytes
    content = await file.read(limit + 1)
    if len(content) > limit:
        raise HTTPException(413, f"File exceeds the {limit // (1024 * 1024)} MB upload limit")
    name = file.filename or "upload"
    try:
        if source_type == "auto":
            source_type = detect_source_type(name, content)
        if is_evtx(content):
            content = await run_in_threadpool(evtx_to_xml, content)  # wevtutil can take a while: keep the app responsive
            source_type = "windows"
    except UnsupportedFile as exc:
        raise HTTPException(415, str(exc)) from None
    result = import_logs(session, source_type, name, content)
    return {**result, "source_type": source_type}
