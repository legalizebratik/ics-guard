import asyncio
import json
import struct
import time
from datetime import datetime, timezone

from prometheus_client import Counter, Gauge, start_http_server

OUTCOMES = ("ok", "exception", "unexpected", "timeout", "connection")
attempts = Counter("ics_scada_probe_attempts", "Completed control reads", ["outcome"])
duration = Gauge("ics_scada_probe_duration_seconds", "Duration of the last control read")
success = Gauge("ics_scada_probe_success", "Last control read returned a valid valve register")


async def read_valve(transaction: int) -> tuple[str, int | None]:
    reader, writer = await asyncio.open_connection("127.0.0.1", 502)
    try:
        writer.write(struct.pack(">HHHBBHH", transaction, 0, 6, 1, 3, 1, 1))
        await writer.drain()
        reply_id, protocol, length, unit = struct.unpack(">HHHB", await reader.readexactly(7))
        if reply_id != transaction or protocol != 0 or unit != 1 or length not in (3, 5):
            return "unexpected", None
        pdu = await reader.readexactly(length - 1)
        if length == 3 and pdu[0] == 0x83:
            return "exception", pdu[1]
        if length == 5 and pdu[:2] == bytes((3, 2)):
            value = int.from_bytes(pdu[2:], "big")
            if value <= 100:
                return "ok", value
        return "unexpected", None
    finally:
        writer.close()


async def main() -> None:
    for outcome in OUTCOMES:
        attempts.labels(outcome)
    start_http_server(9118, addr="172.30.50.10")
    sequence = 0
    while True:
        sequence += 1
        timestamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        start = time.monotonic()
        detail = None
        try:
            async with asyncio.timeout(0.8):
                outcome, detail = await read_valve(sequence % 65536)
        except TimeoutError:
            outcome = "timeout"
        except (OSError, asyncio.IncompleteReadError):
            outcome = "connection"
        elapsed = time.monotonic() - start
        attempts.labels(outcome).inc()
        duration.set(elapsed)
        success.set(int(outcome == "ok"))
        print(json.dumps(dict(ts=timestamp, sequence=sequence, outcome=outcome,
                              duration_ms=round(elapsed * 1000, 3), detail=detail)), flush=True)
        await asyncio.sleep(max(0, 1 - (time.monotonic() - start)))


if __name__ == "__main__":
    asyncio.run(main())
