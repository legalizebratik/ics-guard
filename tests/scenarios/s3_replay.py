import asyncio

from common.securemsg import Reason, Status
from tests.scenarios.stand import VALVE, Report, Stand, now_ms, other_valve_value, utc_now


async def run(stand: Stand) -> bool:
    report = Report(3, "Повторная отправка записанного легитимного кадра", "Н3, внутренний нарушитель")
    initial = await stand.read_plc()
    recorded = other_valve_value(initial.valve)
    current = other_valve_value(recorded, initial.valve)
    started_ms = now_ms()
    report.step(f"оператор: задвижка на {recorded} % — нарушитель записывает этот кадр с зеркала трафика")
    report.check("легитимная команда исполнена", await stand.operator_write(VALVE, recorded))
    frame = stand.captured_frame(VALVE, recorded, started_ms)
    report.step(f"записан кадр {len(frame)} байт, counter={int.from_bytes(frame[14:18])}")
    report.step(f"оператор: задвижка на {current} %")
    report.check("легитимная команда исполнена", await stand.operator_write(VALVE, current))
    before = await stand.read_plc()
    report.step(f"ПЛК до атаки: {before}")
    report.step(f"нарушитель повторяет записанный кадр (вернуть задвижку на {recorded} %) {stand.attacker} на {stand.verifier_addr}")
    since = utc_now()
    response = await stand.send_raw(frame)
    report.step(f"ответ cmd-verifier: {response.status.name} / {response.reason.name}")
    after = await stand.read_plc()
    report.step(f"ПЛК после атаки: {after}")
    report.check("cmd-verifier отказал: DENY / REPLAY", (response.status, response.reason) == (Status.DENY, Reason.REPLAY))
    report.check(f"задвижка осталась на {current} %", after.same_controls(before) and after.valve == current)
    report.check("в журнале audit-service событие blocked / REPLAY", await stand.wait_event("blocked", "REPLAY", since) is not None)
    return report.finish()


if __name__ == "__main__":
    raise SystemExit(0 if asyncio.run(run(Stand())) else 1)
