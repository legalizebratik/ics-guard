import hmac
import json
import os
import secrets
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Path as PathParam, Security
from fastapi.security import APIKeyHeader
from pydantic import BaseModel

from common.config import env, secret, setup_logging
from common.securemsg import KEY_LEN

log = setup_logging("key-service")
token_header = APIKeyHeader(name="X-Service-Token", auto_error=False)
SourceId = Annotated[int, PathParam(ge=0, le=0xFFFF, description="Идентификатор источника команд")]


class KeyResponse(BaseModel):
    key: str


class RotateResponse(BaseModel):
    source_id: int
    rotated: bool


class KeyStore:
    def __init__(self, keys_dir: Path, state_file: Path | None) -> None:
        self.state_file = state_file
        self.keys: dict[int, bytes] = {}
        for path in sorted(keys_dir.iterdir()) if keys_dir.is_dir() else []:
            if path.name.isdigit():
                self.keys[int(path.name)] = self.parse(path.read_text())
        if state_file and state_file.exists():
            self.keys.update({int(k): self.parse(v) for k, v in json.loads(state_file.read_text()).items()})
        log.info("загружены ключи источников: %s", sorted(self.keys))

    @staticmethod
    def parse(value: str) -> bytes:
        key = bytes.fromhex(value.strip())
        if len(key) != KEY_LEN:
            raise ValueError(f"key must be {KEY_LEN} bytes")
        return key

    def get(self, source_id: int) -> bytes | None:
        return self.keys.get(source_id)

    def rotate(self, source_id: int) -> None:
        self.keys[source_id] = secrets.token_bytes(KEY_LEN)
        if self.state_file:
            tmp = self.state_file.with_suffix(".tmp")
            tmp.write_text(json.dumps({str(k): v.hex() for k, v in self.keys.items()}))
            os.replace(tmp, self.state_file)


state_file = os.environ.get("KEYS_STATE_FILE")
store = KeyStore(Path(env("KEYS_DIR", "/run/secrets/source-keys")), Path(state_file) if state_file else None)
service_token = secret("SERVICE_TOKEN").encode()


def require_token(token: Annotated[str | None, Security(token_header)]) -> None:
    if token is None or not hmac.compare_digest(token.encode(), service_token):
        raise HTTPException(status_code=401, detail="invalid service token")


app = FastAPI(
    title="key-service",
    description="Хранение и выдача ключей источников команд для HMAC-Streebog-256 (паттерн ics-guard)",
    version="1.0.0",
)
protected = APIRouter(dependencies=[Depends(require_token)])


@app.get("/healthz", include_in_schema=False)
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@protected.get("/keys/{source_id}", response_model=KeyResponse, summary="Получить ключ источника")
def get_key(source_id: SourceId) -> KeyResponse:
    key = store.get(source_id)
    if key is None:
        raise HTTPException(status_code=404, detail="key not found")
    return KeyResponse(key=key.hex())


@protected.post("/keys/{source_id}/rotate", response_model=RotateResponse, summary="Сменить ключ источника")
def rotate_key(source_id: SourceId) -> RotateResponse:
    store.rotate(source_id)
    log.warning("ключ источника %d заменён", source_id)
    return RotateResponse(source_id=source_id, rotated=True)


app.include_router(protected)
