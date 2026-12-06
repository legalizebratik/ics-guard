import hmac
import json
import threading
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Response, Security
from fastapi.security import APIKeyHeader
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Histogram,
    disable_created_metrics,
    generate_latest,
)
from pydantic import BaseModel, Field

from common.config import env, secret, setup_logging
from common.securemsg import Reason

MAX_RECENT = 1000
LATENCY_BUCKETS = (0.0005, 0.001, 0.0015, 0.002, 0.003, 0.005, 0.01)

disable_created_metrics()
log = setup_logging("audit-service")
token_header = APIKeyHeader(name="X-Service-Token", auto_error=False)
ReasonName = Literal["OK", "KEY_NOT_FOUND", "BAD_MAC", "STALE", "REPLAY", "BAD_FORMAT"]


class Event(BaseModel):
    source_id: int | None = Field(ge=0, le=0xFFFF)
    decision: Literal["accepted", "blocked"]
    reason: ReasonName
    latency_ms: float = Field(ge=0)
    ts: datetime


class Metrics:
    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.accepted = Counter(
            "ics_commands_accepted_total", "Команды, пропущенные к ПЛК", registry=self.registry
        )
        self.blocked = Counter(
            "ics_commands_blocked_total", "Команды, заблокированные cmd-verifier", ["reason"], registry=self.registry
        )
        self.latency = Histogram(
            "ics_verify_latency_seconds", "Время проверки команды", buckets=LATENCY_BUCKETS, registry=self.registry
        )
        for reason in Reason:
            if reason is not Reason.OK:
                self.blocked.labels(reason=reason.name)

    def observe(self, event: Event) -> None:
        if event.decision == "accepted":
            self.accepted.inc()
        else:
            self.blocked.labels(reason=event.reason).inc()
        self.latency.observe(event.latency_ms / 1000)


class Journal:
    def __init__(self, path: Path, metrics: Metrics) -> None:
        self.path = path
        self.metrics = metrics
        self.lock = threading.Lock()
        self.recent: deque[dict] = deque(maxlen=MAX_RECENT)
        path.parent.mkdir(parents=True, exist_ok=True)
        restored = 0
        if path.exists():
            with path.open() as journal:
                for line in journal:
                    if line.strip():
                        record = json.loads(line)
                        metrics.observe(Event.model_validate(record))
                        self.recent.append(record)
                        restored += 1
        log.info("журнал %s, восстановлено событий: %d", path, restored)

    def append(self, event: Event) -> None:
        record = event.model_dump(mode="json")
        line = json.dumps(record, ensure_ascii=False)
        with self.lock:
            with self.path.open("a") as journal:
                journal.write(line + "\n")
            self.recent.append(record)
            self.metrics.observe(event)

    def last(self, limit: int) -> list[dict]:
        with self.lock:
            return list(self.recent)[-limit:]


metrics = Metrics()
journal = Journal(Path(env("AUDIT_LOG_PATH", "/var/lib/audit/events.jsonl")), metrics)
service_token = secret("SERVICE_TOKEN").encode()


def require_token(token: Annotated[str | None, Security(token_header)]) -> None:
    if token is None or not hmac.compare_digest(token.encode(), service_token):
        raise HTTPException(status_code=401, detail="invalid service token")


app = FastAPI(
    title="audit-service",
    description="Журнал решений cmd-verifier и метрики Prometheus (паттерн ics-guard)",
    version="1.0.0",
)


@app.post("/events", status_code=201, dependencies=[Depends(require_token)], summary="Записать событие проверки")
def post_event(event: Event) -> dict[str, str]:
    journal.append(event)
    return {"status": "stored"}


@app.get("/events", dependencies=[Depends(require_token)], summary="Последние события журнала")
def get_events(limit: Annotated[int, Query(ge=1, le=MAX_RECENT)] = 100) -> list[Event]:
    return [Event.model_validate(record) for record in journal.last(limit)]


@app.get("/healthz", include_in_schema=False)
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/metrics", summary="Метрики Prometheus")
def get_metrics() -> Response:
    return Response(generate_latest(metrics.registry), media_type=CONTENT_TYPE_LATEST)
