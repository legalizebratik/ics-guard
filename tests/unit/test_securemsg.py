import asyncio
import struct

import pytest

from common.securemsg import (
    DEFAULT_FRESHNESS_WINDOW_MS,
    MAC_LEN,
    MAX_FRAME_LEN,
    FrameFormatError,
    Reason,
    Response,
    Status,
    compute_mac,
    decode_frame,
    decode_response,
    encode_frame,
    encode_response,
    gateway_exception,
    read_message,
    read_modbus_adu,
    verify,
)

KEY = bytes(range(32))
OTHER_KEY = bytes(range(32, 64))
SOURCE_ID = 7
NOW_MS = 1_761_900_000_000
WRITE_PUMP_ON = bytes.fromhex("0001 0000 0006 01 06 0000 0001".replace(" ", ""))


def make_frame(
    counter: int = 1,
    timestamp_ms: int = NOW_MS,
    key: bytes = KEY,
    adu: bytes = WRITE_PUMP_ON,
    source_id: int = SOURCE_ID,
) -> bytes:
    return encode_frame(source_id, timestamp_ms, counter, adu, key)


def run_verify(
    data: bytes,
    counters: dict[int, int] | None = None,
    now_ms: int = NOW_MS,
    keys: dict[int, bytes] | None = None,
    not_before_ms: int | None = None,
):
    store = {SOURCE_ID: KEY} if keys is None else keys

    async def lookup(source_id: int) -> bytes | None:
        return store.get(source_id)

    return asyncio.run(verify(data, lookup, {} if counters is None else counters, now_ms, not_before_ms=not_before_ms))


def test_hmac_streebog256_reference_vector() -> None:
    data = bytes.fromhex("0126bdb87800af214341456563780100")
    expected = "a1aa5f7de402d7b3d323f2991c8d4534013137010a83754fd0af6d7cd4922ed9"
    assert compute_mac(KEY, data).hex() == expected


def test_frame_layout_is_big_endian() -> None:
    frame = make_frame(counter=0x01020304, timestamp_ms=0x0A0B0C0D0E0F1011)
    signed = struct.pack(">HQIH", SOURCE_ID, 0x0A0B0C0D0E0F1011, 0x01020304, len(WRITE_PUMP_ON)) + WRITE_PUMP_ON
    expected = struct.pack(">I", len(signed) + MAC_LEN) + signed + compute_mac(KEY, signed)
    assert frame == expected


def test_frame_roundtrip() -> None:
    decoded = decode_frame(make_frame(counter=42))
    assert decoded.source_id == SOURCE_ID
    assert decoded.timestamp_ms == NOW_MS
    assert decoded.counter == 42
    assert decoded.adu == WRITE_PUMP_ON
    assert decoded.mac == compute_mac(KEY, decoded.signed_part)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda f: f[:-1],
        lambda f: f + b"\x00",
        lambda f: f[:10],
        lambda f: b"",
        lambda f: struct.pack(">I", len(f) + 10) + f[4:],
        lambda f: f[:18] + struct.pack(">H", len(WRITE_PUMP_ON) + 1) + f[20:],
        lambda f: f[:22] + b"\x00\x01" + f[24:],
        lambda f: f[:24] + b"\x00\x09" + f[26:],
    ],
    ids=["truncated_mac", "trailing_byte", "truncated_header", "empty", "frame_len", "adu_len", "protocol_id", "mbap_len"],
)
def test_malformed_frame_rejected(mutate) -> None:
    data = mutate(make_frame())
    with pytest.raises(FrameFormatError):
        decode_frame(data)
    assert run_verify(data).reason is Reason.BAD_FORMAT


def test_encode_rejects_invalid_adu() -> None:
    with pytest.raises(FrameFormatError):
        encode_frame(SOURCE_ID, NOW_MS, 1, b"\x00\x01", KEY)


def test_valid_frame_allowed_and_counter_updated() -> None:
    counters: dict[int, int] = {}
    verdict = run_verify(make_frame(counter=5), counters)
    assert verdict.status is Status.ALLOW
    assert verdict.reason is Reason.OK
    assert verdict.frame is not None and verdict.frame.adu == WRITE_PUMP_ON
    assert counters == {SOURCE_ID: 5}


def test_counter_zero_accepted_first() -> None:
    assert run_verify(make_frame(counter=0)).allowed


def test_unknown_source_key_not_found() -> None:
    assert run_verify(make_frame(source_id=99)).reason is Reason.KEY_NOT_FOUND


def test_foreign_key_bad_mac() -> None:
    counters: dict[int, int] = {}
    verdict = run_verify(make_frame(key=OTHER_KEY), counters)
    assert verdict.status is Status.DENY
    assert verdict.reason is Reason.BAD_MAC
    assert counters == {}


@pytest.mark.parametrize("offset", [10, 14, 30], ids=["timestamp", "counter", "adu"])
def test_tampered_frame_bad_mac(offset: int) -> None:
    data = bytearray(make_frame())
    data[offset] ^= 0x01
    assert run_verify(bytes(data)).reason is Reason.BAD_MAC


def test_tampered_mac_bad_mac() -> None:
    data = bytearray(make_frame())
    data[-1] ^= 0xFF
    assert run_verify(bytes(data)).reason is Reason.BAD_MAC


@pytest.mark.parametrize("shift", [DEFAULT_FRESHNESS_WINDOW_MS + 1, -DEFAULT_FRESHNESS_WINDOW_MS - 1, 60_000])
def test_stale_timestamp(shift: int) -> None:
    counters: dict[int, int] = {}
    verdict = run_verify(make_frame(timestamp_ms=NOW_MS - shift), counters)
    assert verdict.reason is Reason.STALE
    assert counters == {}


@pytest.mark.parametrize("shift", [DEFAULT_FRESHNESS_WINDOW_MS, -DEFAULT_FRESHNESS_WINDOW_MS])
def test_freshness_window_boundary_inclusive(shift: int) -> None:
    assert run_verify(make_frame(timestamp_ms=NOW_MS - shift)).allowed


def test_replay_same_frame() -> None:
    counters: dict[int, int] = {}
    data = make_frame(counter=10)
    assert run_verify(data, counters).allowed
    assert run_verify(data, counters).reason is Reason.REPLAY
    assert counters == {SOURCE_ID: 10}


def test_replay_lower_counter() -> None:
    counters = {SOURCE_ID: 10}
    assert run_verify(make_frame(counter=9), counters).reason is Reason.REPLAY
    assert run_verify(make_frame(counter=11), counters).allowed
    assert counters == {SOURCE_ID: 11}


def test_counters_independent_per_source() -> None:
    counters = {SOURCE_ID: 10}
    keys = {SOURCE_ID: KEY, 8: OTHER_KEY}
    assert run_verify(make_frame(counter=1, source_id=8, key=OTHER_KEY), counters, keys=keys).allowed


def test_mac_checked_before_freshness() -> None:
    assert run_verify(make_frame(key=OTHER_KEY, timestamp_ms=0)).reason is Reason.BAD_MAC


def test_freshness_checked_before_replay() -> None:
    counters = {SOURCE_ID: 10}
    assert run_verify(make_frame(counter=3, timestamp_ms=0), counters).reason is Reason.STALE


def test_forged_counter_does_not_advance_state() -> None:
    counters = {SOURCE_ID: 10}
    run_verify(make_frame(counter=1_000_000, key=OTHER_KEY), counters)
    assert counters == {SOURCE_ID: 10}
    assert run_verify(make_frame(counter=11), counters).allowed


def test_response_roundtrip() -> None:
    allow = Response(Status.ALLOW, Reason.OK, WRITE_PUMP_ON)
    deny = Response(Status.DENY, Reason.REPLAY)
    assert decode_response(encode_response(allow)) == allow
    assert decode_response(encode_response(deny)) == deny
    assert encode_response(deny) == b"\x00\x00\x00\x02\x01\x04"


def test_response_unknown_reason_rejected() -> None:
    with pytest.raises(FrameFormatError):
        decode_response(b"\x00\x00\x00\x02\x01\x63")


def test_gateway_exception() -> None:
    assert gateway_exception(WRITE_PUMP_ON) == bytes.fromhex("000100000003" "01" "86" "0b")


def feed(data: bytes) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    reader.feed_eof()
    return reader


def test_read_message_from_stream() -> None:
    frame = make_frame()

    async def scenario() -> tuple[bytes, bytes]:
        reader = feed(frame + frame)
        return await read_message(reader), await read_message(reader)

    assert asyncio.run(scenario()) == (frame, frame)


def test_read_message_rejects_oversized() -> None:
    async def scenario() -> bytes:
        return await read_message(feed(struct.pack(">I", MAX_FRAME_LEN + 1)))

    with pytest.raises(FrameFormatError):
        asyncio.run(scenario())


def test_read_modbus_adu_from_stream() -> None:
    async def scenario() -> bytes:
        return await read_modbus_adu(feed(WRITE_PUMP_ON + b"\xff"))

    assert asyncio.run(scenario()) == WRITE_PUMP_ON


def test_frame_before_takeover_boundary_is_replay() -> None:
    counters: dict[int, int] = {}
    verdict = run_verify(make_frame(counter=50, timestamp_ms=NOW_MS - 1), counters, not_before_ms=NOW_MS)
    assert verdict.reason is Reason.REPLAY
    assert counters == {}


def test_frame_at_takeover_boundary_allowed() -> None:
    assert run_verify(make_frame(counter=50, timestamp_ms=NOW_MS), not_before_ms=NOW_MS).allowed


def test_stale_reported_before_takeover_boundary() -> None:
    frame = make_frame(timestamp_ms=NOW_MS - DEFAULT_FRESHNESS_WINDOW_MS - 1)
    assert run_verify(frame, not_before_ms=NOW_MS).reason is Reason.STALE


def test_bad_mac_reported_before_takeover_boundary() -> None:
    assert run_verify(make_frame(key=OTHER_KEY), not_before_ms=NOW_MS + 1).reason is Reason.BAD_MAC
