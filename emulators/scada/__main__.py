import argparse
import asyncio
import itertools
import sys
import threading

from pymodbus.client import AsyncModbusTcpClient
from pymodbus.exceptions import ModbusException

from common.config import env, split_address, setup_logging, stop_event

PUMP = 0
VALVE = 1
PRESSURE = 2
DEMO_STEPS: tuple[tuple[int, int], ...] = ((PUMP, 1), (VALVE, 30), (VALVE, 70), (VALVE, 100), (VALVE, 50), (PUMP, 0), (VALVE, 0))

log = setup_logging("scada-emulator")


class Operator:
    def __init__(self, address: str) -> None:
        host, port = split_address(address)
        self.client = AsyncModbusTcpClient(host, port=port, timeout=5, retries=0)

    async def __aenter__(self) -> "Operator":
        if not await self.client.connect():
            raise ConnectionError(f"нет связи с {self.client.comm_params.host}:{self.client.comm_params.port}")
        return self

    async def __aexit__(self, *_: object) -> None:
        self.client.close()

    async def read(self) -> tuple[int, int, int] | None:
        try:
            response = await self.client.read_holding_registers(PUMP, count=3, device_id=1)
        except ModbusException as error:
            log.error("чтение регистров: %s", error)
            return None
        if response.isError():
            log.error("чтение регистров отклонено, код исключения %s", getattr(response, "exception_code", "?"))
            return None
        pump, valve, pressure = response.registers
        return pump, valve, pressure

    async def write(self, register: int, value: int) -> bool:
        try:
            response = await self.client.write_register(register, value, device_id=1)
        except ModbusException as error:
            log.error("запись регистра %d: %s", register, error)
            return False
        if response.isError():
            log.error("запись регистра %d=%d отклонена, код исключения %s", register, value, getattr(response, "exception_code", "?"))
            return False
        log.info("команда выполнена: %s", describe_command(register, value))
        return True


def describe_command(register: int, value: int) -> str:
    if register == PUMP:
        return "пуск насоса" if value else "останов насоса"
    return f"задвижка на {value} %"


def describe_state(state: tuple[int, int, int]) -> str:
    pump, valve, pressure = state
    return f"насос {'в работе' if pump else 'остановлен'}, задвижка {valve} %, давление {pressure / 100:.2f} МПа"


def parse_command(words: list[str]) -> tuple[int, int]:
    match words:
        case ["pump", "on"]:
            return PUMP, 1
        case ["pump", "off"]:
            return PUMP, 0
        case ["valve", value] if value.isdigit() and 0 <= int(value) <= 100:
            return VALVE, int(value)
    raise ValueError("команды: pump on | pump off | valve 0..100 | read")


async def poll(operator: Operator, interval_s: float) -> None:
    while True:
        if state := await operator.read():
            log.info("состояние: %s", describe_state(state))
        await asyncio.sleep(interval_s)


async def demo(operator: Operator, step_s: float) -> None:
    for register, value in itertools.cycle(DEMO_STEPS):
        await asyncio.sleep(step_s)
        await operator.write(register, value)


def stdin_lines() -> asyncio.Queue[str]:
    loop = asyncio.get_running_loop()
    lines: asyncio.Queue[str] = asyncio.Queue()

    def pump() -> None:
        for line in sys.stdin:
            loop.call_soon_threadsafe(lines.put_nowait, line)
        loop.call_soon_threadsafe(lines.put_nowait, "")

    threading.Thread(target=pump, name="stdin", daemon=True).start()
    return lines


async def console(operator: Operator, lines: asyncio.Queue[str]) -> None:
    while line := await lines.get():
        words = line.split()
        if not words:
            continue
        if words == ["read"]:
            if state := await operator.read():
                print(describe_state(state), flush=True)
            continue
        try:
            await operator.write(*parse_command(words))
        except ValueError as error:
            print(error, flush=True)


async def run_operator(address: str, interval_s: float, demo_step_s: float) -> None:
    stop = stop_event()
    session = asyncio.create_task(operator_session(address, interval_s, demo_step_s))
    await asyncio.wait([session, asyncio.create_task(stop.wait())], return_when=asyncio.FIRST_COMPLETED)
    session.cancel()


async def operator_session(address: str, interval_s: float, demo_step_s: float) -> None:
    lines = stdin_lines() if sys.stdin.isatty() else asyncio.Queue()
    while True:
        try:
            async with Operator(address) as operator:
                tasks = [poll(operator, interval_s)]
                if demo_step_s > 0:
                    tasks.append(demo(operator, demo_step_s))
                if sys.stdin.isatty():
                    tasks.append(console(operator, lines))
                await asyncio.gather(*tasks)
        except (ConnectionError, ModbusException) as error:
            log.error("%s, повтор через 3 с", error)
            await asyncio.sleep(3)


async def run_once(address: str, words: list[str]) -> int:
    async with Operator(address) as operator:
        if words == ["read"]:
            state = await operator.read()
            if state:
                print(describe_state(state))
            return 0 if state else 1
        return 0 if await operator.write(*parse_command(words)) else 1


def main() -> int:
    parser = argparse.ArgumentParser(prog="scada-emulator")
    parser.add_argument("command", nargs="*", default=["operator"])
    parser.add_argument("--target", default=env("SCADA_TARGET", "127.0.0.1:502"))
    parser.add_argument("--interval", type=float, default=float(env("POLL_INTERVAL_S", "2")))
    parser.add_argument("--demo-step", type=float, default=float(env("DEMO_STEP_S", "0")))
    args = parser.parse_args()
    if args.command == ["operator"]:
        asyncio.run(run_operator(args.target, args.interval, args.demo_step))
        return 0
    try:
        return asyncio.run(run_once(args.target, args.command))
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2
    except ConnectionError as error:
        print(error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
