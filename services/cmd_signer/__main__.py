import asyncio
import os
import time
from pathlib import Path

from common.config import client_ssl_context, env, env_int, secret, setup_logging, split_address, stop_event
from common.keyclient import KeyClient
from common.securemsg import (
    MAX_RESPONSE_LEN,
    FrameFormatError,
    Response,
    Status,
    decode_response,
    encode_frame,
    gateway_exception,
    read_message,
    read_modbus_adu,
)

COUNTER_RESERVE = 1000
VERIFIER_TIMEOUT_S = 5.0
MAX_COUNTER = 0xFFFFFFFF

log = setup_logging("cmd-signer")


class CounterAllocator:
    def __init__(self, state_file: Path) -> None:
        self.state_file = state_file
        self.next_value = int(state_file.read_text()) if state_file.exists() else 0
        self.reserved_until = self.next_value
        self.reserve()

    def reserve(self) -> None:
        self.reserved_until = self.next_value + COUNTER_RESERVE
        if self.reserved_until > MAX_COUNTER:
            raise RuntimeError("counter space exhausted, rotate source key and reset counter")
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(str(self.reserved_until))
        os.replace(tmp, self.state_file)

    def next(self) -> int:
        if self.next_value >= self.reserved_until:
            self.reserve()
        value = self.next_value
        self.next_value += 1
        return value


class Signer:
    def __init__(self) -> None:
        self.source_id = env_int("SOURCE_ID", 1)
        self.keys = KeyClient(
            env("KEY_SERVICE_URL"), secret("SERVICE_TOKEN"), client_ssl_context(), env_int("KEY_CACHE_TTL_S", 10)
        )
        self.counters = CounterAllocator(Path(env("COUNTER_STATE_FILE", "/var/lib/cmd-signer/counter")))
        self.verifier_host, self.verifier_port = split_address(env("VERIFIER_ADDR"))
        tap = os.environ.get("TAP_FILE")
        self.tap = Path(tap) if tap else None
        self.lock = asyncio.Lock()
        self.verifier: tuple[asyncio.StreamReader, asyncio.StreamWriter] | None = None

    def mirror(self, frame: bytes) -> None:
        if self.tap is not None:
            with self.tap.open("a") as tap:
                tap.write(f"{time.time_ns() // 1_000_000} {frame.hex()}\n")

    async def handle(self, scada_reader: asyncio.StreamReader, scada_writer: asyncio.StreamWriter) -> None:
        log.info("подключение SCADA %s", scada_writer.get_extra_info("peername"))
        try:
            while True:
                adu = await read_modbus_adu(scada_reader)
                scada_writer.write(await self.forward(adu))
                await scada_writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, FrameFormatError):
            pass
        finally:
            scada_writer.close()
            log.info("отключение SCADA")

    async def forward(self, adu: bytes) -> bytes:
        key = await self.keys.get(self.source_id)
        if key is None:
            log.error("нет ключа для источника %d", self.source_id)
            return gateway_exception(adu)
        async with self.lock:
            frame = encode_frame(self.source_id, time.time_ns() // 1_000_000, self.counters.next(), adu, key)
            self.mirror(frame)
            response = None
            for attempt in range(2):
                try:
                    response = await self.exchange(frame)
                    break
                except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, FrameFormatError) as error:
                    log.error(
                        "cmd-verifier %s:%d: ошибка обмена (попытка %d): %r",
                        self.verifier_host, self.verifier_port, attempt + 1, error,
                    )
                    self.drop()
        if response is None:
            return gateway_exception(adu)
        if response.status is Status.DENY:
            log.warning("команда отклонена cmd-verifier: %s", response.reason.name)
            return gateway_exception(adu)
        return response.adu

    async def exchange(self, frame: bytes) -> Response:
        if self.verifier is None or self.verifier[1].is_closing():
            self.verifier = await asyncio.wait_for(
                asyncio.open_connection(self.verifier_host, self.verifier_port), VERIFIER_TIMEOUT_S
            )
        reader, writer = self.verifier
        writer.write(frame)
        await writer.drain()
        return decode_response(await asyncio.wait_for(read_message(reader, MAX_RESPONSE_LEN), VERIFIER_TIMEOUT_S))

    def drop(self) -> None:
        if self.verifier is not None:
            self.verifier[1].close()
        self.verifier = None


async def main() -> None:
    stop = stop_event()
    signer = Signer()
    host, port = env("LISTEN_HOST", "127.0.0.1"), env_int("LISTEN_PORT", 502)
    server = await asyncio.start_server(signer.handle, host, port)
    log.info(
        "cmd-signer слушает %s:%d, источник %d, cmd-verifier %s:%d",
        host, port, signer.source_id, signer.verifier_host, signer.verifier_port,
    )
    await stop.wait()
    server.close()
    async with signer.lock:
        signer.drop()
    log.info("cmd-signer остановлен")


if __name__ == "__main__":
    asyncio.run(main())
