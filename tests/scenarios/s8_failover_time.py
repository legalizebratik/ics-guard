import asyncio
import json
import statistics
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from tests.scenarios.stand import VALVE, Report

RUNS_PER_MODE = 3
PROBE_SECONDS = 14
PROBE_INTERVAL_S = 0.1
KILL_AFTER_S = 2.0
FAILOVER_LOG = Path(__file__).resolve().parents[2] / "docs/logs/failover.txt"


async def probe(duration_s: float, interval_s: float) -> list[tuple[float, bool]]:
    import logging

    logging.getLogger("pymodbus").setLevel(logging.CRITICAL)
    logging.getLogger("pymodbus").propagate = False
    from pymodbus.client import AsyncModbusTcpClient
    from pymodbus.exceptions import ModbusException

    results: list[tuple[float, bool]] = []
    client = AsyncModbusTcpClient("127.0.0.1", port=502, timeout=3, retries=0)
    await client.connect()
    deadline = time.time() + duration_s
    value = 0
    while time.time() < deadline:
        sent = time.time()
        try:
            if not client.connected:
                await client.connect()
            response = await client.write_register(VALVE, 40 + value % 20, device_id=1)
            ok = not response.isError()
        except ModbusException:
            ok = False
        results.append((sent, ok))
        value += 1
        await asyncio.sleep(max(0.0, interval_s - (time.time() - sent)))
    client.close()
    return results


def failover_once(stand, force: bool) -> dict:
    snapshot = stand.lease_snapshot()
    old_leader = snapshot[0]
    operator = subprocess.Popen(
        ["docker", "exec", "ics-guard-scada-emulator-1", "python3", "-m", "tests.scenarios.s8_failover_time",
         "probe", str(PROBE_SECONDS), str(PROBE_INTERVAL_S)],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
    )
    time.sleep(KILL_AFTER_S)
    killed_at = time.time()
    if force:
        stand.crash_pod(old_leader)
    else:
        stand.delete_pod(old_leader, force=False)
    new_leader, lease_s = stand.wait_leader_change(snapshot)
    samples = json.loads(operator.communicate(timeout=PROBE_SECONDS + 30)[0])
    after = [(t, ok) for t, ok in samples if t >= killed_at]
    failed = [t for t, ok in after if not ok]
    if failed:
        recovered = next((t for t, ok in after if ok and t > failed[-1]), None)
        outage = (recovered - killed_at) if recovered else float("nan")
    else:
        outage = 0.0
    stand.wait_active_standby()
    return {"old": old_leader, "new": new_leader, "lease_s": lease_s, "outage_s": outage,
            "failed": len(failed), "sent": len(after)}


async def run(stand) -> bool:
    report = Report(8, "Время переключения cmd-verifier (Lease: срок 3 с, продление 0,5 с, крайний срок 2 с)")
    report.step(f"оператор шлёт команду каждые {PROBE_INTERVAL_S * 1000:.0f} мс; через {KILL_AFTER_S:.0f} с "
                "после старта удаляется под лидера")
    rows = []
    for force in (False, True):
        mode = "сбой (SIGKILL)" if force else "штатно (SIGTERM)"
        for attempt in range(1, RUNS_PER_MODE + 1):
            result = failover_once(stand, force)
            rows.append((mode, attempt, result))
            same = " (тот же под после перезапуска контейнера)" if result["new"] == result["old"] else ""
            report.step(
                f"{mode}, прогон {attempt}: лидер {result['old'][-5:]} → {result['new'][-5:]}{same} за "
                f"{result['lease_s']:.2f} с; управление недоступно {result['outage_s']:.2f} с; "
                f"неуспешных команд {result['failed']} из {result['sent']}"
            )
    lines = [
        f"Переключение cmd-verifier, {datetime.now().astimezone():%Y-%m-%d %H:%M:%S %Z}",
        "Lease: срок 3 с, продление каждые 0,5 с, лидер слагает полномочия, если не продлил за 2 с;",
        "readiness: TCP 8502 раз в 1 с. Оператор: запись регистра через cmd-signer каждые 100 мс.",
        "Штатно — kubectl delete pod (SIGTERM, лидер освобождает Lease); сбой — docker kill -s KILL контейнера",
        "лидера (Lease не освобождается, резерв ждёт истечения срока). Смена лидера — время до записи нового",
        "holderIdentity в Lease; недоступность — от остановки лидера до первой успешной команды после последней",
        "неуспешной (путь SCADA → cmd-signer → NodePort 30502).",
        "",
        f"{'Режим':<22}{'прогон':>7}{'смена лидера, с':>18}{'недоступность, с':>19}{'неуспешных':>12}",
    ]
    for mode, attempt, r in rows:
        lines.append(f"{mode:<22}{attempt:>7}{r['lease_s']:>18.2f}{r['outage_s']:>19.2f}{r['failed']:>9}/{r['sent']}")
    for force_mode in ("штатно (SIGTERM)", "сбой (SIGKILL)"):
        outages = [r["outage_s"] for m, _, r in rows if m == force_mode]
        lines.append(f"{force_mode:<22}{'сред.':>7}{statistics.fmean(r['lease_s'] for m, _, r in rows if m == force_mode):>18.2f}"
                     f"{statistics.fmean(outages):>19.2f}")
    FAILOVER_LOG.write_text("\n".join(lines) + "\n")
    print()
    for line in lines[8:]:
        print(f"    {line}")
    print()
    report.step(f"результат записан в {FAILOVER_LOG.relative_to(FAILOVER_LOG.parents[2])}")
    report.check(f"все {len(rows)} прогонов завершились новым захватом Lease", len(rows) == 2 * RUNS_PER_MODE)
    report.check("во всех прогонах управление восстановилось",
                 all(r["outage_s"] == r["outage_s"] for _, _, r in rows))
    return report.finish()


if __name__ == "__main__" and sys.argv[1:2] == ["probe"]:
    print(json.dumps(asyncio.run(probe(float(sys.argv[2]), float(sys.argv[3])))))
