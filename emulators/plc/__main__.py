import asyncio
import math
import time

from pymodbus.constants import ExcCodes
from pymodbus.server import ModbusTcpServer
from pymodbus.simulator import DataType, SimData, SimDevice

from common.config import env, env_int, setup_logging, stop_event

PUMP = 0
VALVE = 1
PRESSURE = 2
STATIC_PRESSURE = 20
SHUTOFF_PRESSURE = 520
OPEN_VALVE_PRESSURE = 340
TIME_CONSTANT_S = 2.0
WRITE_FUNCTIONS = {6, 16}
REGISTER_NAMES = {PUMP: "насос", VALVE: "задвижка", PRESSURE: "давление"}

log = setup_logging("plc-emulator")


class PumpStation:
    def __init__(self) -> None:
        self.pressure = float(STATIC_PRESSURE)
        self.updated_at = time.monotonic()

    def target_pressure(self, pump: int, valve: int) -> float:
        if not pump:
            return STATIC_PRESSURE
        return SHUTOFF_PRESSURE - (SHUTOFF_PRESSURE - OPEN_VALVE_PRESSURE) * valve / 100

    def advance(self, pump: int, valve: int) -> int:
        now = time.monotonic()
        factor = 1 - math.exp(-(now - self.updated_at) / TIME_CONSTANT_S)
        self.pressure += (self.target_pressure(pump, valve) - self.pressure) * factor
        self.updated_at = now
        return round(self.pressure)

    @staticmethod
    def validate(address: int, values: list[int]) -> ExcCodes | None:
        for register, value in enumerate(values, start=address):
            if register == PUMP and value not in (0, 1):
                return ExcCodes.ILLEGAL_VALUE
            if register == VALVE and not 0 <= value <= 100:
                return ExcCodes.ILLEGAL_VALUE
            if register == PRESSURE:
                return ExcCodes.ILLEGAL_ADDRESS
        return None

    async def action(
        self,
        function_code: int,
        start_address: int,
        address: int,
        count: int,
        registers: list[int],
        set_values: list[int] | list[bool] | None,
    ) -> ExcCodes | None:
        base = -start_address
        registers[base + PRESSURE] = self.advance(registers[base + PUMP], registers[base + VALVE])
        if function_code not in WRITE_FUNCTIONS or set_values is None:
            return None
        values = [int(value) for value in set_values]
        if error := self.validate(address, values):
            log.warning("отклонена запись fc=%d адрес=%d значения=%s: %s", function_code, address, values, error.name)
            return error
        for register, value in enumerate(values, start=address):
            log.info(
                "запись fc=%d регистр %d (%s): %d -> %d",
                function_code,
                register,
                REGISTER_NAMES.get(register, "?"),
                registers[base + register],
                value,
            )
        return None


async def main() -> None:
    stop = stop_event()
    station = PumpStation()
    device = SimDevice(
        id=0,
        simdata=[SimData(address=0, values=[0, 0, STATIC_PRESSURE], datatype=DataType.REGISTERS)],
        action=station.action,
    )
    address = (env("PLC_LISTEN_HOST", "0.0.0.0"), env_int("PLC_LISTEN_PORT", 502))
    log.info("эмулятор ПЛК НПС слушает %s:%d", *address)
    server = ModbusTcpServer(device, address=address)
    serving = asyncio.create_task(server.serve_forever())
    await stop.wait()
    await server.shutdown()
    serving.cancel()
    log.info("эмулятор ПЛК остановлен")


if __name__ == "__main__":
    asyncio.run(main())
