import asyncio
import secrets
import ssl
import struct
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from pymodbus.client import AsyncModbusTcpClient

from common.config import env, env_int, secret, split_address
from common.securemsg import (
    DEFAULT_FRESHNESS_WINDOW_MS,
    MAX_RESPONSE_LEN,
    Response,
    decode_frame,
    decode_response,
    encode_frame,
    read_message,
)

PUMP = 0
VALVE = 1
WRITE_SINGLE_REGISTER = 6
RULE = "─" * 72
CLOCK_MARGIN_S = 1


@dataclass(frozen=True)
class PlcState:
    pump: int
    valve: int
    pressure: int

    def __str__(self) -> str:
        return (
            f"насос {'в работе' if self.pump else 'остановлен'}, "
            f"задвижка {self.valve} %, давление {self.pressure / 100:.2f} МПа"
        )

    def same_controls(self, other: "PlcState") -> bool:
        return (self.pump, self.valve) == (other.pump, other.valve)


class BaseStand:
    signer_addr: str
    verifier_addr: str
    plc_addr: str
    audit_url: str
    source_id: int
    window_ms: int
    ssl_context: ssl.SSLContext
    token: str
    attacker: str

    async def modbus(self, address: str) -> AsyncModbusTcpClient:
        host, port = split_address(address)
        client = AsyncModbusTcpClient(host, port=port, timeout=5, retries=0)
        if not await client.connect():
            raise ConnectionError(f"нет связи с {address}")
        return client

    async def read_plc(self) -> PlcState:
        client = await self.modbus(self.plc_addr)
        try:
            response = await client.read_holding_registers(PUMP, count=3, device_id=1)
        finally:
            client.close()
        if response.isError():
            raise RuntimeError(f"ПЛК отклонил чтение: {response}")
        return PlcState(*response.registers)

    async def operator_write(self, register: int, value: int) -> bool:
        raise NotImplementedError

    async def send_raw(self, frame: bytes) -> Response:
        raise NotImplementedError

    def tap_lines(self) -> list[str]:
        raise NotImplementedError

    def close(self) -> None:
        pass

    def forged_frame(self, register: int, value: int, counter: int) -> bytes:
        adu = struct.pack(">HHHBBHH", 0x4242, 0, 6, 1, WRITE_SINGLE_REGISTER, register, value)
        return encode_frame(self.source_id, now_ms(), counter, adu, secrets.token_bytes(32))

    def captured_frame(self, register: int, value: int, since_ms: int) -> bytes:
        pdu = struct.pack(">BHH", WRITE_SINGLE_REGISTER, register, value)
        found = None
        for line in self.tap_lines():
            stamp, hex_frame = line.split()
            frame = bytes.fromhex(hex_frame)
            if int(stamp) >= since_ms and decode_frame(frame).adu[7:] == pdu:
                found = frame
        if found is None:
            raise RuntimeError(f"в зеркале трафика нет кадра записи регистра {register}={value}")
        return found

    async def events_since(self, since: datetime, limit: int = 200) -> list[dict]:
        async with httpx.AsyncClient(
            base_url=self.audit_url, verify=self.ssl_context, headers={"X-Service-Token": self.token}
        ) as http:
            response = await http.get("/events", params={"limit": limit})
            response.raise_for_status()
        return [
            event for event in response.json()
            if datetime.fromisoformat(event["ts"]) >= since and event["source_id"] == self.source_id
        ]

    async def wait_event(self, decision: str, reason: str, since: datetime, timeout_s: float = 5.0) -> dict | None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            for event in reversed(await self.events_since(since, 50)):
                if event["decision"] == decision and event["reason"] == reason:
                    return event
            await asyncio.sleep(0.2)
        return None


class Stand(BaseStand):
    def __init__(self) -> None:
        self.attacker = "из сетевого пространства SCADA-хоста"
        self.signer_addr = env("SIGNER_ADDR", "127.0.0.1:502")
        self.verifier_addr = env("VERIFIER_ADDR")
        self.plc_addr = env("PLC_ADDR")
        self.audit_url = env("AUDIT_SERVICE_URL")
        self.source_id = env_int("SOURCE_ID", 1)
        self.window_ms = env_int("FRESHNESS_WINDOW_MS", DEFAULT_FRESHNESS_WINDOW_MS)
        self.tap = Path(env("TAP_FILE", "/var/lib/tap/frames.log"))
        self.ssl_context = ssl.create_default_context(cafile=env("CA_FILE"))
        self.token = secret("SERVICE_TOKEN")

    async def operator_write(self, register: int, value: int) -> bool:
        client = await self.modbus(self.signer_addr)
        try:
            response = await client.write_register(register, value, device_id=1)
        finally:
            client.close()
        return not response.isError()

    async def send_raw(self, frame: bytes) -> Response:
        reader, writer = await asyncio.open_connection(*split_address(self.verifier_addr))
        try:
            writer.write(frame)
            await writer.drain()
            return decode_response(await asyncio.wait_for(read_message(reader, MAX_RESPONSE_LEN), 5))
        finally:
            writer.close()

    def tap_lines(self) -> list[str]:
        return self.tap.read_text().splitlines()


def now_ms() -> int:
    return time.time_ns() // 1_000_000


def utc_exact() -> datetime:
    return datetime.now(timezone.utc)


def utc_now() -> datetime:
    return datetime.now(timezone.utc) - timedelta(seconds=CLOCK_MARGIN_S)


class Report:
    def __init__(self, number: int, title: str, intruder: str | None = None) -> None:
        self.number = number
        self.checks: list[tuple[str, bool]] = []
        print(RULE)
        print(f"Сценарий {number}. {title}")
        if intruder:
            print(f"Модель нарушителя: {intruder}")
        print(f"Время: {datetime.now().astimezone():%Y-%m-%d %H:%M:%S %Z}")
        print(RULE)

    def step(self, text: str) -> None:
        print(f"  • {text}")

    def check(self, text: str, passed: bool) -> None:
        self.checks.append((text, passed))
        print(f"  [{'OK' if passed else 'ОШИБКА'}] {text}")

    def finish(self) -> bool:
        passed = all(ok for _, ok in self.checks)
        print(RULE)
        verdict = "УСПЕХ" if passed else "ПРОВАЛ"
        print(f"ИТОГ сценария {self.number}: {verdict} ({sum(ok for _, ok in self.checks)}/{len(self.checks)} проверок)")
        print(RULE)
        print()
        return passed


def other_valve_value(current: int, *avoid: int) -> int:
    for candidate in (37, 63, 25, 75, 45):
        if candidate != current and candidate not in avoid:
            return candidate
    raise AssertionError

