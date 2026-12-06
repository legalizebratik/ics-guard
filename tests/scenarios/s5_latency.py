import asyncio
import json
import statistics
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from tests.scenarios.stand import VALVE, Report

COMMANDS = 1000
WARMUP = 20
DIRECT_NODE_PORT = 31502
LATENCY_LOG = Path(__file__).resolve().parents[2] / "docs/logs/latency.txt"
TEMPORARY_EXPOSURE = """
apiVersion: v1
kind: Service
metadata:
  name: plc-latency-baseline
  namespace: plant
  labels: {app.kubernetes.io/part-of: ics-guard, purpose: latency-baseline}
spec:
  type: NodePort
  selector: {app.kubernetes.io/name: plc-emulator}
  ports: [{name: modbus, port: 502, targetPort: modbus, nodePort: %d}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: plc-latency-baseline-from-scada-host
  namespace: plant
  labels: {app.kubernetes.io/part-of: ics-guard, purpose: latency-baseline}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/name: plc-emulator}}
  policyTypes: [Ingress]
  ingress:
    - from: [{ipBlock: {cidr: 172.30.50.10/32}}]
      ports: [{protocol: TCP, port: 502}]
""" % DIRECT_NODE_PORT


async def measure(address: str, count: int) -> list[float]:
    from pymodbus.client import AsyncModbusTcpClient

    host, _, port = address.rpartition(":")
    client = AsyncModbusTcpClient(host, port=int(port), timeout=5, retries=0)
    if not await client.connect():
        raise ConnectionError(address)
    samples = []
    try:
        for index in range(count + WARMUP):
            started = time.perf_counter()
            response = await client.write_register(VALVE, index % 101, device_id=1)
            elapsed = (time.perf_counter() - started) * 1000
            if response.isError():
                raise RuntimeError(f"ошибка команды {index}: {response}")
            if index >= WARMUP:
                samples.append(elapsed)
    finally:
        client.close()
    return samples


def percentile(samples: list[float], q: float) -> float:
    ordered = sorted(samples)
    return ordered[min(len(ordered) - 1, round(q * (len(ordered) - 1)))]


def summary(samples: list[float]) -> dict[str, float]:
    return {
        "p50": percentile(samples, 0.50),
        "p95": percentile(samples, 0.95),
        "max": max(samples),
        "mean": statistics.fmean(samples),
    }


def measure_in_scada(address: str) -> list[float]:
    result = subprocess.run(
        ["docker", "exec", "ics-guard-scada-emulator-1", "python3", "-m", "tests.scenarios.s5_latency",
         "measure", address, str(COMMANDS)],
        check=True, capture_output=True, text=True,
    )
    return json.loads(result.stdout)


def wait_direct_path(address: str, timeout_s: float = 40.0) -> float:
    started = time.monotonic()
    probe = ("import socket, sys; h, p = sys.argv[1].rsplit(':', 1); "
             "socket.create_connection((h, int(p)), 1).close()")
    while time.monotonic() - started < timeout_s:
        if subprocess.run(["docker", "exec", "ics-guard-scada-emulator-1", "python3", "-c", probe, address],
                          capture_output=True).returncode == 0:
            return time.monotonic() - started
        time.sleep(1)
    raise RuntimeError("временный прямой путь к ПЛК не открылся")


async def run(stand) -> bool:
    report = Report(5, f"Задержка: {COMMANDS} команд напрямую в ПЛК и {COMMANDS} через паттерн")
    direct_addr = f"{stand.node}:{DIRECT_NODE_PORT}"
    report.step("команда: запись регистра задвижки (Modbus fc=06), последовательно, одно соединение, "
                f"первые {WARMUP} — прогрев, в статистику не входят")
    report.step(f"без паттерна: SCADA-хост 172.30.50.10 → временный NodePort {direct_addr} → plc-emulator")
    report.step(f"через паттерн: SCADA → cmd-signer 127.0.0.1:502 → {stand.verifier_addr} → cmd-verifier → plc-emulator")
    subprocess.run(["kubectl", "apply", "-f", "-"], input=TEMPORARY_EXPOSURE, text=True, check=True,
                   capture_output=True)
    try:
        report.step(f"временный прямой путь открыт через {wait_direct_path(direct_addr):.0f} с "
                    "(NodePort + NetworkPolicy только для 172.30.50.10)")
        direct = measure_in_scada(direct_addr)
    finally:
        subprocess.run(["kubectl", "delete", "-f", "-", "--ignore-not-found"], input=TEMPORARY_EXPOSURE,
                       text=True, capture_output=True)
        report.step("временный прямой путь удалён")
    pattern = measure_in_scada("127.0.0.1:502")
    direct_stats, pattern_stats = summary(direct), summary(pattern)
    lines = [
        f"Замер задержки, {datetime.now().astimezone():%Y-%m-%d %H:%M:%S %Z}",
        f"Команд на каждый путь: {COMMANDS} (+{WARMUP} прогрев), запись регистра задвижки fc=06, последовательно",
        f"Без паттерна:  SCADA-хост → NodePort {DIRECT_NODE_PORT} → plc-emulator",
        "Через паттерн: SCADA → cmd-signer → NodePort 30502 → cmd-verifier (лидер) → plc-emulator",
        "",
        f"{'Путь':<16}{'p50, мс':>10}{'p95, мс':>10}{'max, мс':>10}{'среднее, мс':>14}",
    ]
    for name, stats in (("без паттерна", direct_stats), ("через паттерн", pattern_stats)):
        lines.append(f"{name:<16}{stats['p50']:>10.2f}{stats['p95']:>10.2f}{stats['max']:>10.2f}{stats['mean']:>14.2f}")
    lines.append(f"{'добавка паттерна':<16}{pattern_stats['p50'] - direct_stats['p50']:>10.2f}"
                 f"{pattern_stats['p95'] - direct_stats['p95']:>10.2f}{'':>10}"
                 f"{pattern_stats['mean'] - direct_stats['mean']:>14.2f}")
    LATENCY_LOG.write_text("\n".join(lines) + "\n")
    print()
    for line in lines[5:]:
        print(f"    {line}")
    print()
    report.step(f"результат записан в {LATENCY_LOG.relative_to(LATENCY_LOG.parents[2])}")
    report.check(f"выполнено {len(direct)} команд без паттерна", len(direct) == COMMANDS)
    report.check(f"выполнено {len(pattern)} команд через паттерн, все приняты ПЛК", len(pattern) == COMMANDS)
    return report.finish()


if __name__ == "__main__" and sys.argv[1:2] == ["measure"]:
    print(json.dumps(asyncio.run(measure(sys.argv[2], int(sys.argv[3])))))
