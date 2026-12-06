import argparse
import asyncio

from tests.scenarios import s1_legit, s2_foreign_key, s3_replay, s4_stale
from tests.scenarios.stand import RULE, Stand

SCENARIOS = {1: s1_legit.run, 2: s2_foreign_key.run, 3: s3_replay.run, 4: s4_stale.run}
CLUSTER_ONLY = (5, 6, 7, 8)


async def run_all(stand, numbers: list[int]) -> bool:
    if hasattr(stand, "node"):
        from tests.scenarios import s5_latency, s6_replay_other_ip, s7_failover_replay, s8_failover_time

        SCENARIOS.update({5: s5_latency.run, 6: s6_replay_other_ip.run, 7: s7_failover_replay.run,
                          8: s8_failover_time.run})
    results = {number: await SCENARIOS[number](stand) for number in numbers}
    print(RULE)
    print("Сводка:")
    for number, passed in results.items():
        print(f"  сценарий {number}: {'УСПЕХ' if passed else 'ПРОВАЛ'}")
    print(RULE)
    return all(results.values())


def main() -> int:
    parser = argparse.ArgumentParser(prog="scenarios")
    parser.add_argument("--cluster", action="store_true", help="стенд в Kubernetes, запуск с хоста")
    parser.add_argument("numbers", nargs="*", type=int, choices=range(1, 9))
    args = parser.parse_args()
    if args.cluster:
        from tests.scenarios.cluster import ClusterStand

        stand = ClusterStand()
        numbers = args.numbers or [1, 2, 3, 4, 5, 6, 7, 8]
    else:
        stand = Stand()
        numbers = args.numbers or [1, 2, 3, 4]
        if unsupported := [n for n in numbers if n in CLUSTER_ONLY]:
            parser.error(f"сценарии {unsupported} — только с --cluster")
    try:
        return 0 if asyncio.run(run_all(stand, numbers)) else 1
    finally:
        stand.close()


if __name__ == "__main__":
    raise SystemExit(main())
