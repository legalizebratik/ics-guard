from datetime import datetime, timedelta, timezone

from services.cmd_verifier.leader import Action, LeaseState, decide, micro_time, parse_lease, parse_micro_time

NOW = datetime(2026, 10, 31, 12, 0, 0, 123456, tzinfo=timezone.utc)
ME = "cmd-verifier-a"
OTHER = "cmd-verifier-b"


def lease(holder: str | None, renewed_ago_s: float | None, duration_s: int = 3) -> LeaseState:
    renew = None if renewed_ago_s is None else NOW - timedelta(seconds=renewed_ago_s)
    return LeaseState(holder, renew, duration_s, 4, "42")


def test_missing_lease_is_created() -> None:
    assert decide(None, ME, NOW) is Action.CREATE


def test_own_lease_is_renewed() -> None:
    assert decide(lease(ME, 10), ME, NOW) is Action.RENEW


def test_live_foreign_lease_is_followed() -> None:
    assert decide(lease(OTHER, 1), ME, NOW) is Action.FOLLOW


def test_lease_at_expiry_boundary_still_followed() -> None:
    assert decide(lease(OTHER, 3), ME, NOW) is Action.FOLLOW


def test_expired_foreign_lease_is_acquired() -> None:
    assert decide(lease(OTHER, 3.001), ME, NOW) is Action.ACQUIRE


def test_released_lease_is_acquired() -> None:
    assert decide(lease(None, 0), ME, NOW) is Action.ACQUIRE
    assert decide(lease("", 0), ME, NOW) is Action.ACQUIRE


def test_lease_without_renew_time_is_acquired() -> None:
    assert decide(lease(OTHER, None), ME, NOW) is Action.ACQUIRE


def test_micro_time_roundtrip() -> None:
    text = micro_time(NOW)
    assert text == "2026-10-31T12:00:00.123456Z"
    assert parse_micro_time(text) == NOW


def test_parse_lease_from_api_object() -> None:
    body = {
        "metadata": {"name": "cmd-verifier-leader", "resourceVersion": "777"},
        "spec": {
            "holderIdentity": OTHER,
            "leaseDurationSeconds": 3,
            "renewTime": "2026-10-31T12:00:00.123456Z",
            "leaseTransitions": 2,
        },
    }
    assert parse_lease(body) == LeaseState(OTHER, NOW, 3, 2, "777")


def test_parse_empty_lease_spec() -> None:
    state = parse_lease({"metadata": {"resourceVersion": "1"}, "spec": {}})
    assert state == LeaseState(None, None, 0, 0, "1")
    assert decide(state, ME, NOW) is Action.ACQUIRE


def test_update_keeps_metadata_and_bumps_transitions() -> None:
    from services.cmd_verifier.leader import LeaseElector

    body = {
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": {
            "name": "cmd-verifier-leader",
            "namespace": "ics-guard",
            "resourceVersion": "9",
            "labels": {"app.kubernetes.io/name": "cmd-verifier"},
            "annotations": {"kubectl.kubernetes.io/last-applied-configuration": "{}"},
        },
        "spec": {"holderIdentity": OTHER, "leaseDurationSeconds": 3, "leaseTransitions": 2},
    }
    elector = LeaseElector.__new__(LeaseElector)
    elector.name, elector.namespace, elector.duration_s = "cmd-verifier-leader", "ics-guard", 3
    payload = elector.body(ME, NOW, parse_lease(body), acquire=True)
    assert payload["metadata"] == body["metadata"]
    assert payload["spec"] == {
        "holderIdentity": ME,
        "leaseDurationSeconds": 3,
        "renewTime": "2026-10-31T12:00:00.123456Z",
        "acquireTime": "2026-10-31T12:00:00.123456Z",
        "leaseTransitions": 3,
    }
    assert body["spec"]["holderIdentity"] == OTHER


def test_release_sets_empty_holder_and_short_duration() -> None:
    from services.cmd_verifier.leader import LeaseElector

    body = {"metadata": {"name": "l", "resourceVersion": "5"}, "spec": {"holderIdentity": ME, "leaseTransitions": 1}}
    elector = LeaseElector.__new__(LeaseElector)
    elector.name, elector.namespace, elector.duration_s = "l", "ics-guard", 3
    spec = elector.body(None, NOW, parse_lease(body), acquire=False)["spec"]
    assert spec["holderIdentity"] is None and spec["leaseDurationSeconds"] == 1 and spec["leaseTransitions"] == 1
