import asyncio
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx

from common.config import client_ssl_context, env, env_int, secret, setup_logging, split_address, stop_event
from common.keyclient import KeyClient
from common.securemsg import (
    DEFAULT_FRESHNESS_WINDOW_MS,
    FrameFormatError,
    Reason,
    Response,
    Status,
    Verdict,
    encode_response,
    gateway_exception,
    read_message,
    read_modbus_adu,
    verify,
)
from services.cmd_verifier.leader import LeaseElector

AUDIT_QUEUE_SIZE = 10_000
PLC_TIMEOUT_S = 3.0
CLIENT_IDLE_TIMEOUT_S = 300.0
SHUTDOWN_GRACE_S = 10.0
STEP_DOWN_GRACE_S = 0.5

log = setup_logging("cmd-verifier")


class AuditSink:
    def __init__(self, base_url: str, token: str) -> None:
        self.queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=AUDIT_QUEUE_SIZE)
        self.http = httpx.AsyncClient(
            base_url=base_url,
            headers={"X-Service-Token": token},
            verify=client_ssl_context(),
            timeout=2.0,
        )

    def submit(self, verdict: Verdict, latency_ms: float) -> None:
        event = {
            "source_id": verdict.frame.source_id if verdict.frame else None,
            "decision": "accepted" if verdict.allowed else "blocked",
            "reason": verdict.reason.name,
            "latency_ms": round(latency_ms, 3),
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
        }
        try:
            self.queue.put_nowait(event)
        except asyncio.QueueFull:
            log.error("очередь аудита переполнена, событие потеряно: %s", event)

    async def run(self) -> None:
        while True:
            event = await self.queue.get()
            for attempt in range(3):
                try:
                    response = await self.http.post("/events", json=event)
                    response.raise_for_status()
                    break
                except httpx.HTTPError as error:
                    log.error("audit-service: попытка %d не удалась: %r", attempt + 1, error)
                    await asyncio.sleep(0.5 * (attempt + 1))
            else:
                log.error("событие не записано в журнал: %s", event)
            self.queue.task_done()

    async def flush(self, timeout_s: float) -> None:
        try:
            await asyncio.wait_for(self.queue.join(), timeout_s)
        except asyncio.TimeoutError:
            log.error("при остановке не отправлено событий аудита: %d", self.queue.qsize())


class PlcLink:
    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self.lock = asyncio.Lock()
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None

    async def exchange(self, adu: bytes) -> bytes:
        async with self.lock:
            for attempt in range(2):
                try:
                    if self.writer is None or self.writer.is_closing():
                        self.reader, self.writer = await asyncio.wait_for(
                            asyncio.open_connection(self.host, self.port), PLC_TIMEOUT_S
                        )
                    self.writer.write(adu)
                    await self.writer.drain()
                    return await asyncio.wait_for(read_modbus_adu(self.reader), PLC_TIMEOUT_S)
                except (OSError, asyncio.IncompleteReadError) as error:
                    log.warning("ПЛК %s:%d: соединение потеряно (попытка %d): %r", self.host, self.port, attempt + 1, error)
                    self.drop()
                except (asyncio.TimeoutError, FrameFormatError) as error:
                    log.error("ПЛК %s:%d: нет корректного ответа: %r", self.host, self.port, error)
                    self.drop()
                    break
            return gateway_exception(adu)

    def drop(self) -> None:
        if self.writer is not None:
            self.writer.close()
        self.reader = self.writer = None


class Verifier:
    def __init__(self) -> None:
        token = secret("SERVICE_TOKEN")
        self.keys = KeyClient(
            env("KEY_SERVICE_URL"), token, client_ssl_context(), env_int("KEY_CACHE_TTL_S", 10)
        )
        self.audit = AuditSink(env("AUDIT_SERVICE_URL"), token)
        self.plc = PlcLink(*split_address(env("PLC_ADDR")))
        self.window_ms = env_int("FRESHNESS_WINDOW_MS", DEFAULT_FRESHNESS_WINDOW_MS)
        self.clock_skew_ms = env_int("MAX_CLOCK_SKEW_MS", 1000)
        self.host, self.port = env("LISTEN_HOST", "0.0.0.0"), env_int("LISTEN_PORT", 8502)
        self.last_counters: dict[int, int] = {}
        self.busy: dict[asyncio.StreamWriter, bool] = {}
        self.stopping = False
        self.server: asyncio.Server | None = None
        self.takeover_ms: int | None = None

    def not_before_ms(self, now_ms: int) -> int | None:
        if self.takeover_ms is None:
            return None
        boundary = self.takeover_ms + self.clock_skew_ms
        if now_ms > boundary + self.window_ms:
            return None
        return boundary

    async def start_serving(self, takeover_ms: int | None) -> None:
        self.takeover_ms = takeover_ms
        self.stopping = False
        self.server = await asyncio.start_server(self.handle, self.host, self.port)
        if takeover_ms is None:
            log.info("cmd-verifier слушает %s:%d", self.host, self.port)
        else:
            log.warning(
                "cmd-verifier слушает %s:%d; до %d мс после захвата кадры с меткой раньше захвата + %d мс → REPLAY",
                self.host, self.port, self.window_ms + self.clock_skew_ms, self.clock_skew_ms,
            )

    async def stop_serving(self, grace_s: float) -> None:
        if self.server is None:
            return
        self.server.close()
        self.server = None
        await self.drain_connections(grace_s)
        for writer in list(self.busy):
            writer.close()
        self.stopping = False

    async def process(self, data: bytes) -> Response:
        started = time.perf_counter()
        now_ms = time.time_ns() // 1_000_000
        not_before = self.not_before_ms(now_ms)
        verdict = await verify(data, self.keys.get, self.last_counters, now_ms, self.window_ms, not_before)
        latency_ms = (time.perf_counter() - started) * 1000
        self.audit.submit(verdict, latency_ms)
        if not verdict.allowed:
            frame = verdict.frame
            detail = ""
            if verdict.reason is Reason.REPLAY and frame is not None:
                last = self.last_counters.get(frame.source_id, -1)
                detail = (
                    f" (счётчик не больше последнего {last})" if frame.counter <= last
                    else f" (метка {frame.timestamp_ms} раньше границы захвата лидерства {not_before})"
                )
            log.warning(
                "DENY %s source_id=%s counter=%s%s",
                verdict.reason.name,
                frame.source_id if frame else "-",
                frame.counter if frame else "-",
                detail,
            )
            return Response(Status.DENY, verdict.reason)
        if verdict.frame is None:
            return Response(Status.DENY, Reason.BAD_FORMAT)
        log.info("ALLOW source_id=%d counter=%d", verdict.frame.source_id, verdict.frame.counter)
        return Response(Status.ALLOW, Reason.OK, await self.plc.exchange(verdict.frame.adu))

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        log.debug("подключение %s", peer)
        self.busy[writer] = False
        try:
            while not self.stopping:
                try:
                    data = await asyncio.wait_for(read_message(reader), CLIENT_IDLE_TIMEOUT_S)
                except FrameFormatError:
                    self.audit.submit(Verdict(Status.DENY, Reason.BAD_FORMAT), 0.0)
                    writer.write(encode_response(Response(Status.DENY, Reason.BAD_FORMAT)))
                    await writer.drain()
                    break
                self.busy[writer] = True
                writer.write(encode_response(await self.process(data)))
                await writer.drain()
                self.busy[writer] = False
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            self.busy.pop(writer, None)
            writer.close()
            log.debug("отключение %s", peer)

    async def drain_connections(self, timeout_s: float) -> None:
        self.stopping = True
        deadline = time.monotonic() + timeout_s
        while self.busy and time.monotonic() < deadline:
            for writer, busy in list(self.busy.items()):
                if not busy:
                    writer.close()
            await asyncio.sleep(0.05)


async def main() -> None:
    stop = stop_event()
    verifier = Verifier()
    audit_task = asyncio.create_task(verifier.audit.run())
    log.info(
        "cmd-verifier: ПЛК %s:%d, окно свежести %d мс, допуск расхождения часов %d мс",
        verifier.plc.host, verifier.plc.port, verifier.window_ms, verifier.clock_skew_ms,
    )
    elector = None
    if env("LEADER_ELECTION", "0") == "1":
        elector = LeaseElector(
            name=env("LEASE_NAME", "cmd-verifier-leader"),
            namespace=env("POD_NAMESPACE"),
            identity=env("POD_NAME"),
            duration_s=env_int("LEASE_DURATION_S", 3),
            renew_deadline_s=float(env("LEASE_RENEW_DEADLINE_S", "2")),
            retry_s=float(env("LEASE_RETRY_S", "0.5")),
            on_start=verifier.start_serving,
            on_stop=lambda: verifier.stop_serving(STEP_DOWN_GRACE_S),
            heartbeat=Path(env("HEARTBEAT_FILE", "/tmp/heartbeat")),
        )
        election_task = asyncio.create_task(elector.run(stop))
    else:
        await verifier.start_serving(None)
    await stop.wait()
    log.info("остановка: приём новых соединений прекращён, завершаю текущие запросы")
    await verifier.stop_serving(SHUTDOWN_GRACE_S)
    if elector is not None:
        await election_task
        await elector.release()
    await verifier.audit.flush(SHUTDOWN_GRACE_S / 2)
    audit_task.cancel()
    log.info("cmd-verifier остановлен")


if __name__ == "__main__":
    asyncio.run(main())
