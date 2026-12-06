import asyncio

from common.securemsg import Reason, Status
from tests.scenarios.stand import VALVE, Report, Stand, other_valve_value, utc_now


async def run(stand: Stand) -> bool:
    report = Report(2, "Кадр с HMAC на чужом ключе напрямую в cmd-verifier", "Н4, внешний нарушитель")
    before = await stand.read_plc()
    target = other_valve_value(before.valve)
    report.step(f"ПЛК до атаки: {before}")
    report.step(
        f"нарушитель подделывает кадр источника {stand.source_id}: задвижка на {target} %, "
        f"HMAC на случайном ключе, отправка {stand.attacker} прямо на {stand.verifier_addr}"
    )
    since = utc_now()
    response = await stand.send_raw(stand.forged_frame(VALVE, target, counter=2**31))
    report.step(f"ответ cmd-verifier: {response.status.name} / {response.reason.name}")
    after = await stand.read_plc()
    report.step(f"ПЛК после атаки: {after}")
    report.check("cmd-verifier отказал: DENY / BAD_MAC", (response.status, response.reason) == (Status.DENY, Reason.BAD_MAC))
    report.check("состояние насоса и задвижки не изменилось", after.same_controls(before))
    report.check("в журнале audit-service событие blocked / BAD_MAC", await stand.wait_event("blocked", "BAD_MAC", since) is not None)
    return report.finish()


if __name__ == "__main__":
    raise SystemExit(0 if asyncio.run(run(Stand())) else 1)
