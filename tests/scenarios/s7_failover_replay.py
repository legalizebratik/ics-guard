import asyncio
import subprocess
import time

from common.securemsg import Reason, Status, decode_frame
from tests.scenarios.stand import VALVE, Report, now_ms, other_valve_value, utc_exact


async def run(stand) -> bool:
    report = Report(7, "Повтор кадра, перехваченного до переключения, сразу после смены лидера",
                    "Н3, внутренний нарушитель, использует переключение реплик cmd-verifier")
    stand.intruder(stand.intruder_ip)
    old_leader = stand.leader()
    report.step(f"лидер Lease: {old_leader}; защита нового лидера: кадры с меткой раньше "
                f"«захват + {stand.clock_skew_ms} мс» → REPLAY в течение окна свежести")
    initial = await stand.read_plc()
    recorded = other_valve_value(initial.valve)
    current = other_valve_value(recorded, initial.valve)
    started_ms = now_ms()
    report.check(f"оператор: задвижка на {recorded} % (кадр записан с зеркала трафика)",
                 await stand.operator_write(VALVE, recorded))
    frame = stand.captured_frame(VALVE, recorded, started_ms)
    report.check(f"оператор: задвижка на {current} %", await stand.operator_write(VALVE, current))
    standby_name, standby_ip = stand.standby()
    report.step(f"резервная реплика {standby_name}, IP пода {standby_ip}: пока она в резерве, порт 8502 закрыт")
    before = await stand.read_plc()
    report.step(f"ПЛК до атаки: {before}")
    since = utc_exact()
    killed = time.monotonic()
    stand.delete_pod(old_leader, force=False)
    report.step(f"удалён под лидера {old_leader} (штатная остановка, Lease освобождается)")
    response, info = stand.send_from(stand.intruder_ip, frame, deadline_s=10, target=(standby_ip, 8502))
    answered_after = time.monotonic() - killed
    age = now_ms() - decode_frame(frame).timestamp_ms
    new_leader = stand.leader()
    report.step(f"нарушитель {stand.intruder_ip} шлёт записанный кадр прямо на {standby_ip}:8502, пока резерв "
                f"не станет лидером: попыток {info['attempts']}, ответ через {answered_after:.2f} с после "
                f"удаления, возраст кадра {age} мс")
    verdict = f"{response.status.name}/{response.reason.name}" if response else "нет ответа"
    report.step(f"новый лидер: {new_leader}; ответ: {verdict}")
    after = await stand.read_plc()
    report.step(f"ПЛК после атаки: {after}")
    report.check(f"лидером стал резерв {standby_name}", new_leader == standby_name)
    report.check(f"кадр ещё в окне свежести ({age} ≤ {stand.window_ms} мс) — проверяется именно защита лидера",
                 age <= stand.window_ms)
    report.check("новый лидер отказал: DENY / REPLAY",
                 response is not None and (response.status, response.reason) == (Status.DENY, Reason.REPLAY))
    report.check(f"задвижка осталась на {current} %", after.same_controls(before) and after.valve == current)
    marker = subprocess.run(
        ["kubectl", "logs", "-n", "ics-guard", new_leader, "--since=60s"], capture_output=True, text=True
    ).stdout
    guard_lines = [line for line in marker.splitlines() if "раньше границы захвата" in line]
    if guard_lines:
        report.step("лог нового лидера: " + guard_lines[-1].split(" WARNING ", 1)[-1])
    report.check("отказ дала защита нового лидера (метка раньше границы захвата), а не счётчик", bool(guard_lines))
    report.check("в журнале audit-service событие blocked / REPLAY",
                 await stand.wait_event("blocked", "REPLAY", since) is not None)
    resumed = other_valve_value(current, recorded)
    restored = None
    while time.monotonic() - killed < 20:
        if await stand.operator_write(VALVE, resumed):
            restored = time.monotonic() - killed
            break
        await asyncio.sleep(0.2)
    report.check(
        f"оператор снова управляет через cmd-signer и NodePort: задвижка на {resumed} %"
        + (f" (через {restored:.1f} с после удаления лидера)" if restored else ""),
        restored is not None and (await stand.read_plc()).valve == resumed,
    )
    stand.wait_active_standby()
    report.step("cmd-verifier снова в схеме активный/резерв")
    return report.finish()
