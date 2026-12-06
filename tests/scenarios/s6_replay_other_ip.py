import asyncio

from common.securemsg import Reason, Status, decode_frame
from tests.scenarios.stand import VALVE, Report, now_ms, other_valve_value, utc_now

INTRUDER_IPS = [f"172.30.50.{n}" for n in range(80, 90)]


async def run(stand) -> bool:
    report = Report(6, "Повтор перехваченного кадра с разных IP сегмента SCADA",
                    "Н3, внутренний нарушитель в сегменте SCADA, подбирает IP под резервную реплику")
    report.step(f"схема cmd-verifier: активная реплика — лидер Lease {stand.leader()}, вторая — резерв (NotReady)")
    for ip in INTRUDER_IPS:
        stand.intruder(ip)
    report.step(f"подготовлены узлы нарушителя {INTRUDER_IPS[0]}…{INTRUDER_IPS[-1].rsplit('.', 1)[1]}")
    initial = await stand.read_plc()
    recorded = other_valve_value(initial.valve)
    current = other_valve_value(recorded, initial.valve)
    started_ms = now_ms()
    report.check(f"оператор: задвижка на {recorded} % (кадр записан с зеркала трафика)",
                 await stand.operator_write(VALVE, recorded))
    frame = stand.captured_frame(VALVE, recorded, started_ms)
    report.check(f"оператор: задвижка на {current} %", await stand.operator_write(VALVE, current))
    before = await stand.read_plc()
    report.step(f"ПЛК до атаки: {before}")
    since = utc_now()
    results = []
    for ip in INTRUDER_IPS:
        response, _ = stand.send_from(ip, frame)
        age = now_ms() - decode_frame(frame).timestamp_ms
        verdict = f"{response.status.name}/{response.reason.name}" if response else "нет ответа"
        report.step(f"{ip}: повтор кадра counter={decode_frame(frame).counter} через {age} мс → {verdict}")
        results.append((response, age))
    after = await stand.read_plc()
    report.step(f"ПЛК после атаки: {after}")
    fresh = [response for response, age in results if age <= stand.window_ms]
    report.check(f"все повторы в окне свежести ({len(fresh)} из {len(results)}) отклонены как REPLAY",
                 bool(fresh) and all(r and (r.status, r.reason) == (Status.DENY, Reason.REPLAY) for r in fresh))
    report.check(f"задвижка осталась на {current} %", after.same_controls(before) and after.valve == current)
    blocked = [e for e in await stand.events_since(since) if e["decision"] == "blocked" and e["reason"] == "REPLAY"]
    report.check(f"в журнале audit-service {len(blocked)} событий blocked / REPLAY", len(blocked) >= len(fresh))
    return report.finish()
