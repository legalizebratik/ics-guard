import json
import socket
import ssl
import subprocess
import time
from pathlib import Path

from common.securemsg import Response, decode_response
from tests.scenarios.stand import PUMP, VALVE, BaseStand

ROOT = Path(__file__).resolve().parents[2]
SCADA_CONTAINER = "ics-guard-scada-emulator-1"
SEGMENT_NETWORK = "ics-guard_scada-segment"
INTRUDER_IMAGE = "ics-guard/scada-emulator:latest"
TAP_FILE = "/var/lib/tap/frames.log"
PLC_FORWARD_PORT = 15020
AUDIT_FORWARD_PORT = 18082

SENDER = r"""
import json, socket, struct, sys, time
host, port, deadline_s = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
frame = bytes.fromhex(sys.stdin.read().strip())
started = time.monotonic()
attempts, errors = 0, []
while True:
    attempts += 1
    try:
        with socket.create_connection((host, port), timeout=1) as sock:
            sock.settimeout(2)
            sock.sendall(frame)
            head = b""
            while len(head) < 4:
                chunk = sock.recv(4 - len(head))
                if not chunk:
                    raise ConnectionError("closed")
                head += chunk
            (length,) = struct.unpack(">I", head)
            body = b""
            while len(body) < length:
                chunk = sock.recv(length - len(body))
                if not chunk:
                    raise ConnectionError("closed")
                body += chunk
        print(json.dumps({"response": (head + body).hex(), "attempts": attempts,
                          "elapsed_ms": round((time.monotonic() - started) * 1000), "errors": errors[-3:]}))
        break
    except OSError as error:
        errors.append(type(error).__name__)
        if time.monotonic() - started > deadline_s:
            print(json.dumps({"response": None, "attempts": attempts,
                              "elapsed_ms": round((time.monotonic() - started) * 1000), "errors": errors[-3:]}))
            break
        time.sleep(0.05)
"""


def run(command: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(command, check=True, capture_output=True, text=True, **kwargs)


def kubectl(*args: str) -> str:
    return run(["kubectl", *args]).stdout.strip()


def wait_port(port: int, timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.5).close()
            return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"port-forward на 127.0.0.1:{port} не поднялся")


class ClusterStand(BaseStand):
    def __init__(self) -> None:
        self.node = kubectl(
            "get", "nodes", "-o", "jsonpath={.items[0].status.addresses[?(@.type==\"InternalIP\")].address}"
        ).split()[0]
        self.verifier_addr = f"{self.node}:30502"
        self.signer_addr = "cmd-signer 127.0.0.1:502 (контейнер SCADA, 172.30.50.10)"
        self.plc_addr = f"127.0.0.1:{PLC_FORWARD_PORT}"
        self.audit_url = f"https://localhost:{AUDIT_FORWARD_PORT}"
        self.source_id = 1
        self.window_ms = int(self.verifier_env("FRESHNESS_WINDOW_MS") or 5000)
        self.clock_skew_ms = int(self.verifier_env("MAX_CLOCK_SKEW_MS") or 1000)
        self.ssl_context = ssl.create_default_context(cafile=str(ROOT / "secrets/tls/ca.crt"))
        self.token = (ROOT / "secrets/service-token").read_text().strip()
        self.forwards = [
            subprocess.Popen(
                ["kubectl", "port-forward", "-n", "plant", "svc/plc-emulator", f"{PLC_FORWARD_PORT}:502"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ),
            subprocess.Popen(
                ["kubectl", "port-forward", "-n", "ics-guard", "svc/audit-service", f"{AUDIT_FORWARD_PORT}:8082"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ),
        ]
        wait_port(PLC_FORWARD_PORT)
        wait_port(AUDIT_FORWARD_PORT)
        self.intruders: dict[str, str] = {}
        self.intruder_ip = "172.30.50.66"
        self.attacker = f"с узла {self.intruder_ip} сегмента SCADA"

    def verifier_env(self, name: str) -> str:
        containers = json.loads(kubectl("get", "deployment", "cmd-verifier", "-n", "ics-guard", "-o",
                                        "jsonpath={.spec.template.spec.containers}"))
        for item in containers[0].get("env", []):
            if item["name"] == name:
                return item.get("value", "")
        return ""

    def close(self) -> None:
        for forward in self.forwards:
            forward.terminate()
        for name in self.intruders.values():
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)

    def intruder(self, ip: str) -> str:
        if ip not in self.intruders:
            name = f"ics-guard-intruder-{ip.rsplit('.', 1)[1]}"
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            run(["docker", "run", "-d", "--name", name, "--network", SEGMENT_NETWORK, "--ip", ip,
                 "--entrypoint", "sleep", INTRUDER_IMAGE, "3600"])
            self.intruders[ip] = name
        return self.intruders[ip]

    def send_from(
        self, ip: str, frame: bytes, deadline_s: float = 0.0, target: tuple[str, int] | None = None
    ) -> tuple[Response | None, dict]:
        host, port = target or (self.node, 30502)
        result = run(
            ["docker", "exec", "-i", self.intruder(ip), "python3", "-c", SENDER, host, str(port), str(deadline_s)],
            input=frame.hex(),
        )
        info = json.loads(result.stdout)
        response = decode_response(bytes.fromhex(info["response"])) if info["response"] else None
        return response, info

    async def send_raw(self, frame: bytes) -> Response:
        response, info = self.send_from(self.intruder_ip, frame)
        if response is None:
            raise ConnectionError(f"cmd-verifier не ответил: {info}")
        return response

    async def operator_write(self, register: int, value: int) -> bool:
        if register == PUMP:
            words = ["pump", "on" if value else "off"]
        elif register == VALVE:
            words = ["valve", str(value)]
        else:
            raise ValueError(register)
        result = subprocess.run(
            ["docker", "exec", SCADA_CONTAINER, "python3", "-m", "emulators.scada", *words], capture_output=True
        )
        return result.returncode == 0

    def tap_lines(self) -> list[str]:
        return run(["docker", "exec", SCADA_CONTAINER, "cat", TAP_FILE]).stdout.splitlines()

    def leader(self) -> str:
        return kubectl("get", "lease", "cmd-verifier-leader", "-n", "ics-guard", "-o",
                       "jsonpath={.spec.holderIdentity}")

    def standby(self) -> tuple[str, str]:
        leader = self.leader()
        pods = kubectl("get", "pods", "-n", "ics-guard", "-l", "app.kubernetes.io/name=cmd-verifier", "-o",
                       "jsonpath={range .items[*]}{.metadata.name} {.status.podIP}{\"\\n\"}{end}")
        for line in pods.splitlines():
            name, ip = line.split()
            if name != leader:
                return name, ip
        raise RuntimeError("нет резервной реплики cmd-verifier")

    def crash_pod(self, name: str) -> None:
        container = run(["docker", "ps", "-q", "--filter", f"label=io.kubernetes.pod.name={name}",
                         "--filter", "label=io.kubernetes.container.name=cmd-verifier"]).stdout.split()
        if not container:
            raise RuntimeError(f"контейнер пода {name} не найден в Docker")
        run(["docker", "kill", "--signal", "KILL", container[0]])

    def delete_pod(self, name: str, force: bool) -> None:
        args = ["delete", "pod", name, "-n", "ics-guard", "--wait=false"]
        if force:
            args += ["--grace-period=0", "--force"]
        subprocess.run(["kubectl", *args], capture_output=True, check=True)

    def lease_snapshot(self) -> tuple[str, str]:
        holder, _, acquired = kubectl("get", "lease", "cmd-verifier-leader", "-n", "ics-guard", "-o",
                                      "jsonpath={.spec.holderIdentity}|{.spec.acquireTime}").partition("|")
        return holder, acquired

    def wait_leader_change(self, old: tuple[str, str], timeout_s: float = 30.0) -> tuple[str, float]:
        started = time.monotonic()
        while time.monotonic() - started < timeout_s:
            current = self.lease_snapshot()
            if current[0] and current != old:
                return current[0], time.monotonic() - started
            time.sleep(0.1)
        raise RuntimeError(f"лидерство не перешло за {timeout_s} с")

    def wait_active_standby(self, timeout_s: float = 90.0) -> None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            status = kubectl("get", "deployment", "cmd-verifier", "-n", "ics-guard", "-o",
                             "jsonpath={.status.replicas} {.status.readyReplicas} {.status.updatedReplicas}")
            parts = status.split()
            pods = kubectl("get", "pods", "-n", "ics-guard", "-l", "app.kubernetes.io/name=cmd-verifier",
                           "-o", "jsonpath={range .items[*]}{.metadata.deletionTimestamp}{\"|\"}{end}")
            if parts[:2] == ["2", "1"] and "T" not in pods:
                return
            time.sleep(1)
        raise RuntimeError("cmd-verifier не вернулся к схеме активный/резерв")

