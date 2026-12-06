import asyncio

from common.securemsg import Reason, Status, decode_frame
from tests.scenarios.stand import VALVE, Report, Stand, now_ms, other_valve_value, utc_now


async def run(stand: Stand) -> bool:
    report = Report(4, "Кадр с устаревшей меткой времени", "Н3, внутренний нарушитель (отложенный повтор)")
    initial = await stand.read_plc()
    recorded = other_valve_value(initial.valve)
    current = other_valve_value(recorded, initial.valve)
    started_ms = now_ms()
    report.step(f"оператор: задвижка на {recorded} % — нарушитель записывает этот кадр")
    report.check("легитимная команда исполнена", await stand.operator_write(VALVE, recorded))
    frame = stand.captured_frame(VALVE, recorded, started_ms)
    report.step(f"оператор: задвижка на {current} %")
    report.check("легитимная команда исполнена", await stand.operator_write(VALVE, current))
    delay_s = stand.window_ms / 1000 + 1.5
    report.step(f"ожидание {delay_s:.1f} с (окно свежести {stand.window_ms} мс)")
    await asyncio.sleep(delay_s)
    age_ms = now_ms() - decode_frame(frame).timestamp_ms
    before = await stand.read_plc()
    report.step(f"ПЛК до атаки: {before}")
    report.step(f"нарушитель отправляет кадр с меткой времени {age_ms} мс назад {stand.attacker} на {stand.verifier_addr}")
    since = utc_now()
    response = await stand.send_raw(frame)
    report.step(f"ответ cmd-verifier: {response.status.name} / {response.reason.name}")
    after = await stand.read_plc()
    report.step(f"ПЛК после атаки: {after}")
    report.check("cmd-verifier отказал: DENY / STALE", (response.status, response.reason) == (Status.DENY, Reason.STALE))
    report.check(f"задвижка осталась на {current} %", after.same_controls(before) and after.valve == current)
    report.check("в журнале audit-service событие blocked / STALE", await stand.wait_event("blocked", "STALE", since) is not None)
    return report.finish()


if __name__ == "__main__":
    raise SystemExit(0 if asyncio.run(run(Stand())) else 1)
