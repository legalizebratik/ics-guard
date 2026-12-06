import asyncio

from tests.scenarios.stand import VALVE, Report, Stand, other_valve_value, utc_now


async def run(stand: Stand) -> bool:
    report = Report(1, "Легитимная команда оператора через cmd-signer")
    before = await stand.read_plc()
    target = other_valve_value(before.valve)
    report.step(f"ПЛК до команды: {before}")
    report.step(f"оператор SCADA: задвижка на {target} % (через {stand.signer_addr} → cmd-signer → cmd-verifier)")
    since = utc_now()
    executed = await stand.operator_write(VALVE, target)
    after = await stand.read_plc()
    report.step(f"ПЛК после команды: {after}")
    report.check("SCADA получила нормальный ответ ПЛК (не Modbus exception)", executed)
    report.check(f"ПЛК исполнил команду: задвижка {before.valve} % → {after.valve} %", after.valve == target)
    event = await stand.wait_event("accepted", "OK", since)
    report.check("в журнале audit-service событие accepted", event is not None)
    if event:
        report.step(f"событие: {event}")
    return report.finish()


if __name__ == "__main__":
    raise SystemExit(0 if asyncio.run(run(Stand())) else 1)
