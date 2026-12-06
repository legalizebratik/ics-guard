import asyncio
import hmac
import struct
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import IntEnum

import gostcrypto

MAC_LEN = 32
KEY_LEN = 32
FRAME_LEN_SIZE = 4
HEADER = struct.Struct(">HQIH")
RESPONSE_HEADER = struct.Struct(">BB")
MBAP = struct.Struct(">HHHB")
MIN_ADU_LEN = MBAP.size + 1
MAX_ADU_LEN = 260
MAX_FRAME_LEN = HEADER.size + MAX_ADU_LEN + MAC_LEN
MAX_RESPONSE_LEN = RESPONSE_HEADER.size + MAX_ADU_LEN
DEFAULT_FRESHNESS_WINDOW_MS = 5000
GATEWAY_TARGET_FAILED = 0x0B
HMAC_ALGORITHM = "HMAC_GOSTR3411_2012_256"


class Status(IntEnum):
    ALLOW = 0
    DENY = 1


class Reason(IntEnum):
    OK = 0
    KEY_NOT_FOUND = 1
    BAD_MAC = 2
    STALE = 3
    REPLAY = 4
    BAD_FORMAT = 5


class FrameFormatError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class SecureFrame:
    source_id: int
    timestamp_ms: int
    counter: int
    adu: bytes
    mac: bytes

    @property
    def signed_part(self) -> bytes:
        return signed_part(self.source_id, self.timestamp_ms, self.counter, self.adu)


@dataclass(frozen=True, slots=True)
class Response:
    status: Status
    reason: Reason
    adu: bytes = b""


@dataclass(frozen=True, slots=True)
class Verdict:
    status: Status
    reason: Reason
    frame: SecureFrame | None = None

    @property
    def allowed(self) -> bool:
        return self.status is Status.ALLOW


KeyLookup = Callable[[int], Awaitable[bytes | None]]


def compute_mac(key: bytes, data: bytes) -> bytes:
    return gostcrypto.gosthmac.new(HMAC_ALGORITHM, key, data=data).digest()


def macs_equal(expected: bytes, actual: bytes) -> bool:
    return hmac.compare_digest(expected, actual)


def validate_adu(adu: bytes) -> None:
    if not MIN_ADU_LEN <= len(adu) <= MAX_ADU_LEN:
        raise FrameFormatError(f"adu length {len(adu)} out of range")
    _, protocol_id, length, _ = MBAP.unpack_from(adu)
    if protocol_id != 0:
        raise FrameFormatError(f"unexpected protocol id {protocol_id}")
    if length != len(adu) - 6:
        raise FrameFormatError("mbap length mismatch")


def signed_part(source_id: int, timestamp_ms: int, counter: int, adu: bytes) -> bytes:
    return HEADER.pack(source_id, timestamp_ms, counter, len(adu)) + adu


def encode_frame(source_id: int, timestamp_ms: int, counter: int, adu: bytes, key: bytes) -> bytes:
    validate_adu(adu)
    body = signed_part(source_id, timestamp_ms, counter, adu)
    body += compute_mac(key, body)
    return struct.pack(">I", len(body)) + body


def decode_frame(data: bytes) -> SecureFrame:
    if len(data) < FRAME_LEN_SIZE + HEADER.size + MAC_LEN:
        raise FrameFormatError("frame too short")
    (frame_len,) = struct.unpack_from(">I", data)
    if frame_len != len(data) - FRAME_LEN_SIZE:
        raise FrameFormatError("frame_len mismatch")
    source_id, timestamp_ms, counter, adu_len = HEADER.unpack_from(data, FRAME_LEN_SIZE)
    adu_start = FRAME_LEN_SIZE + HEADER.size
    adu_end = adu_start + adu_len
    if adu_end + MAC_LEN != len(data):
        raise FrameFormatError("adu_len mismatch")
    adu = data[adu_start:adu_end]
    validate_adu(adu)
    return SecureFrame(source_id, timestamp_ms, counter, adu, data[adu_end:])


def encode_response(response: Response) -> bytes:
    body = RESPONSE_HEADER.pack(response.status, response.reason) + response.adu
    return struct.pack(">I", len(body)) + body


def decode_response(data: bytes) -> Response:
    if len(data) < FRAME_LEN_SIZE + RESPONSE_HEADER.size:
        raise FrameFormatError("response too short")
    (frame_len,) = struct.unpack_from(">I", data)
    if frame_len != len(data) - FRAME_LEN_SIZE:
        raise FrameFormatError("frame_len mismatch")
    status, reason = RESPONSE_HEADER.unpack_from(data, FRAME_LEN_SIZE)
    try:
        return Response(Status(status), Reason(reason), data[FRAME_LEN_SIZE + RESPONSE_HEADER.size :])
    except ValueError as error:
        raise FrameFormatError(str(error)) from error


async def read_message(reader: asyncio.StreamReader, max_len: int = MAX_FRAME_LEN) -> bytes:
    prefix = await reader.readexactly(FRAME_LEN_SIZE)
    (frame_len,) = struct.unpack(">I", prefix)
    if frame_len > max_len:
        raise FrameFormatError(f"frame_len {frame_len} exceeds {max_len}")
    return prefix + await reader.readexactly(frame_len)


async def read_modbus_adu(reader: asyncio.StreamReader) -> bytes:
    mbap = await reader.readexactly(MBAP.size - 1)
    _, _, length = struct.unpack(">HHH", mbap)
    if not 2 <= length <= MAX_ADU_LEN - 6:
        raise FrameFormatError(f"mbap length {length} out of range")
    return mbap + await reader.readexactly(length)


def gateway_exception(request_adu: bytes) -> bytes:
    transaction_id, protocol_id, _, unit_id = MBAP.unpack_from(request_adu)
    function_code = request_adu[MBAP.size]
    return MBAP.pack(transaction_id, protocol_id, 3, unit_id) + bytes(
        [function_code | 0x80, GATEWAY_TARGET_FAILED]
    )


def is_fresh(timestamp_ms: int, now_ms: int, window_ms: int) -> bool:
    return abs(now_ms - timestamp_ms) <= window_ms


async def verify(
    data: bytes,
    key_lookup: KeyLookup,
    last_counters: dict[int, int],
    now_ms: int,
    window_ms: int = DEFAULT_FRESHNESS_WINDOW_MS,
    not_before_ms: int | None = None,
) -> Verdict:
    try:
        frame = decode_frame(data)
    except FrameFormatError:
        return Verdict(Status.DENY, Reason.BAD_FORMAT)

    key = await key_lookup(frame.source_id)
    if key is None:
        return Verdict(Status.DENY, Reason.KEY_NOT_FOUND, frame)

    if not macs_equal(compute_mac(key, frame.signed_part), frame.mac):
        return Verdict(Status.DENY, Reason.BAD_MAC, frame)

    if not is_fresh(frame.timestamp_ms, now_ms, window_ms):
        return Verdict(Status.DENY, Reason.STALE, frame)

    if frame.counter <= last_counters.get(frame.source_id, -1):
        return Verdict(Status.DENY, Reason.REPLAY, frame)
    if not_before_ms is not None and frame.timestamp_ms < not_before_ms:
        return Verdict(Status.DENY, Reason.REPLAY, frame)
    last_counters[frame.source_id] = frame.counter

    return Verdict(Status.ALLOW, Reason.OK, frame)
