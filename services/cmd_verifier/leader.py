import asyncio
import copy
import logging
import os
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path

import httpx

SERVICE_ACCOUNT_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")

log = logging.getLogger("cmd-verifier")


class Action(Enum):
    CREATE = "create"
    RENEW = "renew"
    ACQUIRE = "acquire"
    FOLLOW = "follow"


@dataclass(frozen=True)
class LeaseState:
    holder: str | None
    renew_time: datetime | None
    duration_s: int
    transitions: int
    resource_version: str
    raw: dict = field(default_factory=dict, compare=False, repr=False)


def decide(lease: LeaseState | None, identity: str, now: datetime) -> Action:
    if lease is None:
        return Action.CREATE
    if lease.holder == identity:
        return Action.RENEW
    if not lease.holder or lease.renew_time is None:
        return Action.ACQUIRE
    if lease.renew_time + timedelta(seconds=lease.duration_s) < now:
        return Action.ACQUIRE
    return Action.FOLLOW


def micro_time(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_micro_time(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def parse_lease(body: dict) -> LeaseState:
    spec = body.get("spec", {})
    return LeaseState(
        holder=spec.get("holderIdentity"),
        renew_time=parse_micro_time(spec.get("renewTime")),
        duration_s=int(spec.get("leaseDurationSeconds") or 0),
        transitions=int(spec.get("leaseTransitions") or 0),
        resource_version=body["metadata"]["resourceVersion"],
        raw=body,
    )


class LeaseElector:
    def __init__(
        self,
        name: str,
        namespace: str,
        identity: str,
        duration_s: int,
        renew_deadline_s: float,
        retry_s: float,
        on_start: Callable[[int], Awaitable[None]],
        on_stop: Callable[[], Awaitable[None]],
        heartbeat: Path,
    ) -> None:
        self.name = name
        self.namespace = namespace
        self.identity = identity
        self.duration_s = duration_s
        self.renew_deadline_s = renew_deadline_s
        self.retry_s = retry_s
        self.on_start = on_start
        self.on_stop = on_stop
        self.heartbeat = heartbeat
        self.leader = False
        self.last_renew = 0.0
        host = os.environ["KUBERNETES_SERVICE_HOST"]
        port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
        self.http = httpx.AsyncClient(
            base_url=f"https://{host}:{port}",
            verify=str(SERVICE_ACCOUNT_DIR / "ca.crt"),
            timeout=max(retry_s, 1.0),
        )
        self.path = f"/apis/coordination.k8s.io/v1/namespaces/{namespace}/leases/{name}"

    def headers(self) -> dict[str, str]:
        token = (SERVICE_ACCOUNT_DIR / "token").read_text().strip()
        return {"Authorization": f"Bearer {token}"}

    async def fetch(self) -> LeaseState | None:
        response = await self.http.get(self.path, headers=self.headers())
        if response.status_code == 404:
            return None
        response.raise_for_status()
        return parse_lease(response.json())

    def body(self, holder: str | None, now: datetime, lease: LeaseState | None, acquire: bool) -> dict:
        if lease is None:
            payload: dict = {
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {"name": self.name, "namespace": self.namespace},
                "spec": {},
            }
        else:
            payload = copy.deepcopy(lease.raw)
            payload.setdefault("spec", {})
        spec = payload["spec"]
        spec["holderIdentity"] = holder
        spec["leaseDurationSeconds"] = self.duration_s if holder else 1
        spec["renewTime"] = micro_time(now)
        spec["leaseTransitions"] = (lease.transitions if lease else 0) + (1 if acquire and lease else 0)
        if acquire:
            spec["acquireTime"] = micro_time(now)
        return payload

    async def write(self, holder: str | None, lease: LeaseState | None, acquire: bool) -> bool:
        now = datetime.now(timezone.utc)
        payload = self.body(holder, now, lease, acquire)
        if lease is None:
            response = await self.http.post(self.path.rsplit("/", 1)[0], json=payload, headers=self.headers())
        else:
            response = await self.http.put(self.path, json=payload, headers=self.headers())
        if response.status_code in (409, 422):
            return False
        response.raise_for_status()
        return True

    async def step(self) -> None:
        lease = await self.fetch()
        action = decide(lease, self.identity, datetime.now(timezone.utc))
        if action is Action.FOLLOW:
            if self.leader:
                await self.step_down(f"лидерство у {lease.holder if lease else '?'}")
            return
        written = await self.write(self.identity, lease, acquire=action is not Action.RENEW or not self.leader)
        if not written:
            if self.leader:
                await self.step_down("конфликт версии Lease")
            return
        self.last_renew = time.monotonic()
        if not self.leader:
            self.leader = True
            takeover_ms = time.time_ns() // 1_000_000
            log.warning("захвачено лидерство (Lease %s/%s, переходов %d)", self.namespace, self.name,
                        (lease.transitions + 1) if lease else 0)
            await self.on_start(takeover_ms)

    async def step_down(self, reason: str) -> None:
        self.leader = False
        log.warning("лидерство потеряно: %s", reason)
        await self.on_stop()

    async def run(self, stop: asyncio.Event) -> None:
        log.info("выбор лидера: Lease %s/%s, участник %s, срок %d с", self.namespace, self.name, self.identity, self.duration_s)
        while not stop.is_set():
            try:
                await self.step()
            except (httpx.HTTPError, OSError, KeyError, ValueError) as error:
                log.error("Lease: ошибка обращения к API: %r", error)
            if self.leader and time.monotonic() - self.last_renew > self.renew_deadline_s:
                await self.step_down("Lease не продлён в срок")
            self.heartbeat.touch()
            try:
                await asyncio.wait_for(stop.wait(), self.retry_s)
            except asyncio.TimeoutError:
                pass

    async def release(self) -> None:
        if not self.leader:
            return
        self.leader = False
        try:
            lease = await self.fetch()
            if lease is not None and lease.holder == self.identity:
                await self.write(None, lease, acquire=False)
                log.warning("лидерство освобождено")
        except (httpx.HTTPError, OSError) as error:
            log.error("Lease не освобождён: %r", error)
