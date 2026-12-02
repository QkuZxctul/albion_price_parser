import hashlib
import io
import struct
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from Crypto.Cipher import AES

# ── Константы Protocol18 ─────────────────────────────────────────────
TYPE_UNKNOWN = 0
TYPE_BOOLEAN = 2
TYPE_BYTE = 3
TYPE_SHORT = 4
TYPE_FLOAT = 5
TYPE_DOUBLE = 6
TYPE_STRING = 7
TYPE_NULL = 8
TYPE_COMPRESSED_INT = 9
TYPE_COMPRESSED_LONG = 10
TYPE_INT1 = 11
TYPE_INT1_NEG = 12
TYPE_INT2 = 13
TYPE_INT2_NEG = 14
TYPE_LONG1 = 15
TYPE_LONG1_NEG = 16
TYPE_LONG2 = 17
TYPE_LONG2_NEG = 18
TYPE_CUSTOM = 19
TYPE_DICTIONARY = 20
TYPE_HASHTABLE = 21
TYPE_OBJECT_ARRAY = 23
TYPE_OPERATION_REQUEST = 24
TYPE_OPERATION_RESP = 25
TYPE_EVENT_DATA = 26
TYPE_BOOL_FALSE = 27
TYPE_BOOL_TRUE = 28
TYPE_SHORT_ZERO = 29
TYPE_INT_ZERO = 30
TYPE_LONG_ZERO = 31
TYPE_FLOAT_ZERO = 32
TYPE_DOUBLE_ZERO = 33
TYPE_BYTE_ZERO = 34
TYPE_ARRAY = 0x40
CUSTOM_TYPE_SLIM_BASE = 0x80

# ── Константы Photon ─────────────────────────────────────────────────
PHOTON_HEADER_LENGTH = 12
COMMAND_HEADER_LENGTH = 12
FRAGMENT_HEADER_LENGTH = 20
MAX_PENDING_SEGMENTS = 64
MAX_SEGMENT_TOTAL_LENGTH = 8 << 20  # 8 MiB

CMD_DISCONNECT = 4
CMD_SEND_RELIABLE = 6
CMD_SEND_UNRELIABLE = 7
CMD_SEND_FRAGMENT = 8

MSG_REQUEST = 2
MSG_RESPONSE = 3
MSG_EVENT = 4
MSG_RESPONSE_ALT = 7
MSG_ENCRYPTED = 131

FLAG_ENCRYPTED = 1
FLAG_CRC_ENABLED = 0xCC
CRC_FIELD_LENGTH = 4


# ── Низкоуровневые читатели Protocol18 ───────────────────────────────
def _read_compressed_uint32(buf: io.BytesIO) -> int:
    value = 0
    shift = 0
    while True:
        b = buf.read(1)
        if not b:
            return 0
        byte = b[0]
        value |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return value
        shift += 7
        if shift >= 35:
            return 0


def _read_compressed_uint64(buf: io.BytesIO) -> int:
    value = 0
    shift = 0
    while True:
        b = buf.read(1)
        if not b:
            return 0
        byte = b[0]
        value |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return value
        shift += 7
        if shift >= 70:
            return 0


def _read_compressed_int32(buf: io.BytesIO) -> int:
    v = _read_compressed_uint32(buf)
    return (v >> 1) ^ -(v & 1)


def _read_compressed_int64(buf: io.BytesIO) -> int:
    v = _read_compressed_uint64(buf)
    return (v >> 1) ^ -(v & 1)


def _read_int16(buf: io.BytesIO) -> int:
    data = buf.read(2)
    if len(data) < 2:
        return 0
    return struct.unpack("<h", data)[0]


def _read_uint16(buf: io.BytesIO) -> int:
    data = buf.read(2)
    if len(data) < 2:
        return 0
    return struct.unpack("<H", data)[0]


def _read_float32(buf: io.BytesIO) -> float:
    data = buf.read(4)
    if len(data) < 4:
        return 0.0
    return struct.unpack("<f", data)[0]


def _read_float64(buf: io.BytesIO) -> float:
    data = buf.read(8)
    if len(data) < 8:
        return 0.0
    return struct.unpack("<d", data)[0]


def _read_string(buf: io.BytesIO) -> str:
    length = _read_compressed_uint32(buf)
    if length <= 0:
        return ""
    data = buf.read(length)
    return data.decode("utf-8", errors="replace")


def _read_count(buf: io.BytesIO) -> int:
    return _read_compressed_uint32(buf)


# ── Десериализация Protocol18 ────────────────────────────────────────
def deserialize_parameter_table(data: bytes) -> Dict[int, Any]:
    """Таблица параметров Protocol18: count:u8 | (key:u8 | typeCode:u8 | value)*"""
    if not data:
        return {}
    buf = io.BytesIO(data)
    count = data[0]
    buf.read(1)
    params: Dict[int, Any] = {}
    for _ in range(count):
        if buf.tell() >= len(data):
            break
        key = buf.read(1)
        if not key:
            break
        key_byte = key[0]
        tc = buf.read(1)
        if not tc:
            break
        params[key_byte] = _deserialize(buf, tc[0])
    return params


def _deserialize(buf: io.BytesIO, tc: int) -> Any:
    if tc >= CUSTOM_TYPE_SLIM_BASE:
        return _deserialize_custom(buf, tc)

    if tc in (TYPE_UNKNOWN, TYPE_NULL):
        return None
    if tc == TYPE_BOOLEAN:
        b = buf.read(1)
        return bool(b[0]) if b else False
    if tc == TYPE_BYTE:
        b = buf.read(1)
        return b[0] if b else 0
    if tc == TYPE_SHORT:
        return _read_int16(buf)
    if tc == TYPE_FLOAT:
        return _read_float32(buf)
    if tc == TYPE_DOUBLE:
        return _read_float64(buf)
    if tc == TYPE_STRING:
        return _read_string(buf)
    if tc == TYPE_COMPRESSED_INT:
        return _read_compressed_int32(buf)
    if tc == TYPE_COMPRESSED_LONG:
        return _read_compressed_int64(buf)
    if tc == TYPE_INT1:
        b = buf.read(1)
        return b[0] if b else 0
    if tc == TYPE_INT1_NEG:
        b = buf.read(1)
        return -(b[0] if b else 0)
    if tc == TYPE_INT2:
        return _read_uint16(buf)
    if tc == TYPE_INT2_NEG:
        return -_read_uint16(buf)
    if tc == TYPE_LONG1:
        b = buf.read(1)
        return b[0] if b else 0
    if tc == TYPE_LONG1_NEG:
        b = buf.read(1)
        return -(b[0] if b else 0)
    if tc == TYPE_LONG2:
        return _read_uint16(buf)
    if tc == TYPE_LONG2_NEG:
        return -_read_uint16(buf)
    if tc == TYPE_CUSTOM:
        return _deserialize_custom(buf, 0)
    if tc == TYPE_DICTIONARY:
        return _deserialize_dictionary(buf)
    if tc == TYPE_HASHTABLE:
        return _deserialize_dictionary(buf)
    if tc == TYPE_OBJECT_ARRAY:
        return _deserialize_object_array(buf)
    if tc == TYPE_OPERATION_REQUEST:
        return _deserialize_operation_request_inner(buf)
    if tc == TYPE_OPERATION_RESP:
        return _deserialize_operation_response_inner(buf)
    if tc == TYPE_EVENT_DATA:
        return _deserialize_event_data_inner(buf)
    if tc == TYPE_BOOL_FALSE:
        return False
    if tc == TYPE_BOOL_TRUE:
        return True
    if tc == TYPE_SHORT_ZERO:
        return 0
    if tc == TYPE_INT_ZERO:
        return 0
    if tc == TYPE_LONG_ZERO:
        return 0
    if tc == TYPE_FLOAT_ZERO:
        return 0.0
    if tc == TYPE_DOUBLE_ZERO:
        return 0.0
    if tc == TYPE_BYTE_ZERO:
        return 0
    if tc == TYPE_ARRAY:
        return _deserialize_nested_array(buf)

    # Типизированный массив
    if tc & TYPE_ARRAY == TYPE_ARRAY:
        return _deserialize_typed_array(buf, tc & ~TYPE_ARRAY)

    return f"ERROR - unknown type 0x{tc:02X}"


def _deserialize_typed_array(buf: io.BytesIO, elem_type: int) -> Any:
    size = _read_count(buf)
    if elem_type == TYPE_BOOLEAN:
        packed_bytes = (size + 7) // 8
        packed = buf.read(packed_bytes)
        return [bool(packed[i // 8] & (1 << (i % 8))) if i // 8 < len(packed) else False for i in range(size)]
    if elem_type == TYPE_BYTE:
        return list(buf.read(size))
    if elem_type == TYPE_SHORT:
        return [_read_int16(buf) for _ in range(size)]
    if elem_type == TYPE_FLOAT:
        return [_read_float32(buf) for _ in range(size)]
    if elem_type == TYPE_DOUBLE:
        return [_read_float64(buf) for _ in range(size)]
    if elem_type == TYPE_STRING:
        return [_read_string(buf) for _ in range(size)]
    if elem_type == TYPE_CUSTOM:
        custom_type_id = buf.read(1)
        cid = custom_type_id[0] if custom_type_id else 0
        return [_deserialize_custom_payload(buf, cid, False) for _ in range(size)]
    if elem_type == TYPE_DICTIONARY:
        return [_deserialize_dictionary(buf) for _ in range(size)]
    if elem_type == TYPE_HASHTABLE:
        return [_deserialize_dictionary(buf) for _ in range(size)]
    if elem_type == TYPE_COMPRESSED_INT:
        return [_read_compressed_int32(buf) for _ in range(size)]
    if elem_type == TYPE_COMPRESSED_LONG:
        return [_read_compressed_int64(buf) for _ in range(size)]
    return [_deserialize(buf, elem_type) for _ in range(size)]


def _deserialize_nested_array(buf: io.BytesIO) -> Any:
    size = _read_count(buf)
    tc = buf.read(1)
    if not tc:
        return None
    elem_type = tc[0]
    return [_deserialize(buf, elem_type) for _ in range(size)]


def _deserialize_object_array(buf: io.BytesIO) -> Any:
    size = _read_count(buf)
    result = []
    for _ in range(size):
        tc = buf.read(1)
        if not tc:
            break
        result.append(_deserialize(buf, tc[0]))
    return result


def _deserialize_dictionary(buf: io.BytesIO) -> Dict[Any, Any]:
    key_tc_b = buf.read(1)
    val_tc_b = buf.read(1)
    if not key_tc_b or not val_tc_b:
        return {}
    key_tc = key_tc_b[0]
    val_tc = val_tc_b[0]
    count = _read_count(buf)
    out: Dict[Any, Any] = {}
    for i in range(count):
        if buf.tell() >= buf.getbuffer().nbytes:
            break
        kt = key_tc
        if key_tc == 0:
            kt_b = buf.read(1)
            if not kt_b:
                break
            kt = kt_b[0]
        vt = val_tc
        if val_tc == 0:
            vt_b = buf.read(1)
            if not vt_b:
                break
            vt = vt_b[0]
        key = _deserialize(buf, kt)
        val = _deserialize(buf, vt)
        try:
            out[key] = val
        except TypeError:
            out[f"UNHASHABLE_{i}_{type(key).__name__}"] = val
    return out


def _deserialize_custom(buf: io.BytesIO, gp_type: int) -> Any:
    is_slim = gp_type >= CUSTOM_TYPE_SLIM_BASE
    if is_slim:
        custom_id = gp_type & 0x7F
    else:
        cid_b = buf.read(1)
        custom_id = cid_b[0] if cid_b else 0
    return _deserialize_custom_payload(buf, custom_id, is_slim)


def _deserialize_custom_payload(buf: io.BytesIO, custom_id: int, is_slim: bool) -> Any:
    size = _read_count(buf)
    if size < 0 or size > (buf.getbuffer().nbytes - buf.tell()):
        if is_slim:
            data = buf.read()
            return {"type": custom_id, "data": data}
        return None
    data = buf.read(size)
    return {"type": custom_id, "data": data}


def _deserialize_operation_request_inner(buf: io.BytesIO) -> Dict[str, Any]:
    op_code_b = buf.read(1)
    op_code = op_code_b[0] if op_code_b else 0
    params = _read_parameter_table_from_buf(buf)
    return {"operationCode": op_code, "parameters": params}


def _deserialize_operation_response_inner(buf: io.BytesIO) -> Optional[Dict[str, Any]]:
    if buf.getbuffer().nbytes - buf.tell() < 3:
        return None
    op_code_b = buf.read(1)
    op_code = op_code_b[0] if op_code_b else 0
    return_code = _read_int16(buf)
    debug_msg = ""
    remaining = buf.getbuffer().nbytes - buf.tell()
    if remaining > 0:
        tc_b = buf.read(1)
        if tc_b:
            val = _deserialize(buf, tc_b[0])
            if isinstance(val, str):
                debug_msg = val
    params = _read_parameter_table_from_buf(buf)
    return {
        "operationCode": op_code,
        "returnCode": return_code,
        "debugMessage": debug_msg,
        "parameters": params,
    }


def _deserialize_event_data_inner(buf: io.BytesIO) -> Dict[str, Any]:
    code_b = buf.read(1)
    code = code_b[0] if code_b else 0
    params = _read_parameter_table_from_buf(buf)
    return {"code": code, "parameters": params}


def _read_parameter_table_from_buf(buf: io.BytesIO) -> Dict[int, Any]:
    count_b = buf.read(1)
    if not count_b:
        return {}
    count = count_b[0]
    params: Dict[int, Any] = {}
    for _ in range(count):
        if buf.tell() >= buf.getbuffer().nbytes:
            break
        key_b = buf.read(1)
        if not key_b:
            break
        tc_b = buf.read(1)
        if not tc_b:
            break
        params[key_b[0]] = _deserialize(buf, tc_b[0])
    return params



# ── Расшифровка (AES-256-CBC, IV=0, PKCS#7) ──────────────────────────
# Ключи сессии = SHA256(96-байтного DH-секрета из памяти игры, g80+0x48).
# Константы запечены на момент последней сессии; если расшифровка не
# удаётся — ключи перечитываются из памяти через SDK (цикл до успеха).
_ENCRYPTION_KEYS = [
    bytes.fromhex("8025248c31cdc5f298af6cc65c685a959b8eeb1820e51c78187b3503286ce6a4"),
    bytes.fromhex("6950fb5c40d99c3b17ea334f671c54b03a354eea2444bef72fb500656a2c363b"),
    bytes.fromhex("5f4f077df470742a254687ae3ea568d3fb2508ce36e9430e3d7d9a8a8b727392"),
]

GAME_EXE = "Albion-Online.exe"

# --- Защита от лишних обращений к памяти игры ---------------------------
# SDK-цикл (загрузка драйвера + скан памяти + выгрузка) занимает ~2-3 с,
# поэтому перечитывание ключей ограничено:
_keys_ok_since = None   # когда последний раз что-то расшифровалось текущими ключами


def _load_keys_from_memory():
    """SDK: DriverManager сам грузит драйвер, читает ключи всех живых g80
    и выгружает драйвер."""
    try:
        from . import albion_key
    except ImportError:
        import albion_key
    dm = albion_key.DriverManager()
    try:
        dm.load_driver()
        keys = dm.get_keys()
        if keys:
            print(f"[KEY] ключи из памяти игры: {len(keys)}")
            return keys
        print("[KEY] g80-инстансы в памяти игры не найдены")
        return None
    except Exception as e:
        print(f"[KEY] {e}")
        return None
    finally:
        try:
            dm.close_driver()   # драйвер выгружается сразу после отработки
        except Exception:
            pass


def refresh_keys():
    print('refresh_keys')
    global _ENCRYPTION_KEYS
    try:
        keys = _load_keys_from_memory()
    except Exception as e:
        print(f"[KEY] не удалось получить ключи: {e}")
        return False
    if keys:
        _ENCRYPTION_KEYS[:] = keys
        print(_ENCRYPTION_KEYS)
        return True
    return False


def _unpad(plain: bytes) -> bytes:
    pad = plain[-1]
    if 1 <= pad <= 16 and plain[-pad:] == bytes([pad]) * pad:
        return plain[:-pad]
    return plain


# ── Разбор расшифрованных сообщений Protocol18 ───────────────────────
# Стандарт Photon 18 (GpBinary):
#   датаграмма: 12 Б заголовок + commandCount команд с длиной;
#   надёжное сообщение: [0xF3][msgType][payload], msgType & 0x80 = AES;
#   payload — обычная структура Protocol18:
#     EventData:         code:u8, table
#     OperationRequest:  code:u8, table
#     OperationResponse: code:u8, returnCode:i16, debugMsg, table
#   table: count:u8, затем (key:u8, type:u8, value)*
#
# Albion кладёт свой код события/операции в параметр 252/253, внешний
# код при этом равен 1. Поэтому op = params[253/252], иначе первый байт.

_LEGACY_MARKET_PREFIX = bytes.fromhex("0100000804004732")


def _read_param_table(data: bytes, offset: int = 0):
    """Строгая таблица параметров Protocol18 -> (params, end, ok)."""
    if not (0 <= offset < len(data)):
        return {}, offset, False
    count = data[offset]
    offset += 1
    params: Dict[int, Any] = {}
    for _ in range(count):
        if offset + 2 > len(data):
            return params, len(data), False
        key = data[offset]
        tc = data[offset + 1]
        offset += 2
        buf = io.BytesIO(data[offset:])
        try:
            params[key] = _deserialize(buf, tc)
        except Exception:
            return params, len(data), False
        used = buf.tell()
        # Типы-константы (None/False/True/Zero*) не занимают байт значения.
        if used == 0 and tc not in (0, 8, 27, 28, 29, 30, 31, 32, 33, 34):
            return params, len(data), False
        offset += used
    return params, offset, True


def _has_error_value(value: Any, depth: int = 0) -> bool:
    if depth > 3:
        return False
    if isinstance(value, str):
        return value.startswith("ERROR")
    if isinstance(value, (list, tuple)):
        return any(_has_error_value(v, depth + 1) for v in value[:16])
    if isinstance(value, dict):
        return any(_has_error_value(v, depth + 1) for v in list(value.values())[:16])
    return False


def _parse_event(data: bytes):
    if not data:
        return None, {}, False
    params, end, ok = _read_param_table(data, 1)
    ok = ok and end == len(data) and not _has_error_value(params)
    return data[0], params, ok


def _parse_request(data: bytes):
    if not data:
        return None, {}, False
    params, end, ok = _read_param_table(data, 1)
    ok = ok and end == len(data) and not _has_error_value(params)
    return data[0], params, ok


def _parse_response(data: bytes):
    if len(data) < 3:
        return None, 0, "", {}, False
    op = data[0]
    return_code = struct.unpack("<h", data[1:3])[0]
    buf = io.BytesIO(data[3:])
    tc = buf.read(1)
    debug_msg = ""
    if tc:
        try:
            value = _deserialize(buf, tc[0])
        except Exception:
            return op, return_code, "", {}, False
        if isinstance(value, str):
            debug_msg = value
    offset = 3 + buf.tell()
    params, end, ok = _read_param_table(data, offset)
    ok = ok and end == len(data) and not _has_error_value(params)
    return op, return_code, debug_msg, params, ok


def _message_valid(plain: bytes, msg_low: int) -> bool:
    if not plain:
        return False
    if msg_low == MSG_EVENT:
        _, params, ok = _parse_event(plain)
        return ok and bool(params)
    if msg_low in (MSG_RESPONSE, MSG_RESPONSE_ALT):
        _, _, _, params, ok = _parse_response(plain)
        return ok and (bool(params) or _looks_like_market(plain))
    if msg_low in (MSG_REQUEST, 6):
        _, params, ok = _parse_request(plain)
        return ok and (bool(params) or _looks_like_market(plain))
    return _looks_like_market(plain)


def _looks_like_market(plain: bytes) -> bool:
    if not plain:
        return False
    if plain.startswith(_LEGACY_MARKET_PREFIX):
        return bool(_extract_json_records(plain))
    return False


def _extract_json_records(plain: bytes, params: Optional[Dict[int, Any]] = None):
    """JSON-записи из параметров/тела (рынок Albion)."""
    import json as _json

    records: List[Any] = []
    dec = _json.JSONDecoder()

    def add_text(text: str):
        pos = 0
        while pos < len(text):
            start = -1
            for i in range(pos, len(text)):
                if text[i] in "{[":
                    start = i
                    break
            if start < 0:
                return
            try:
                obj, end = dec.raw_decode(text, start)
            except ValueError:
                pos = start + 1
                continue
            if isinstance(obj, (dict, list)):
                records.append(obj)
            pos = end

    if params:
        for value in params.values():
            if isinstance(value, str):
                stripped = value.lstrip()
                if stripped[:1] in ("{", "["):
                    add_text(stripped)
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, str) and item.lstrip()[:1] in ("{", "["):
                        add_text(item.lstrip())
    if records:
        return records

    idx = plain.find(b'{"')
    if idx < 0:
        idx = plain.find(b'["')
    if 0 <= idx <= 64:
        add_text(plain[idx:].decode("utf-8", errors="ignore"))
    return records


def _op_from_message(kind: int, op: Optional[int], params: Dict[int, Any]) -> int:
    if kind == MSG_EVENT:
        code = params.get(252)
        if isinstance(code, int) and 0 <= code <= 0xFFFF:
            return code
        return op if isinstance(op, int) else MSG_EVENT
    code = params.get(253)
    if isinstance(code, int) and 0 <= code <= 0xFFFF:
        return code
    return op if isinstance(op, int) else 0


def _looks_decrypted(plain: bytes) -> bool:
    for low in (MSG_EVENT, MSG_RESPONSE, MSG_REQUEST, MSG_RESPONSE_ALT):
        try:
            if _message_valid(plain, low):
                return True
        except Exception:
            continue
    return False


def _decrypt_body_idx(data: bytes, msg_low: Optional[int] = None):
    """AES-256-CBC, IV=0, PKCS#7; перебор известных ключей.
    Возвращает (тело, индекс ключа) или (None, -1)."""
    if not data:
        return None, -1
    ct = data[: len(data) - (len(data) % 16)]
    if len(ct) < 16:
        return None, -1
    for idx, key in enumerate(_ENCRYPTION_KEYS):
        try:
            plain = _unpad(AES.new(key, AES.MODE_CBC, b"" + bytes(16)).decrypt(ct))
        except ValueError:
            continue
        if msg_low is not None:
            if _message_valid(plain, msg_low):
                return plain, idx
        elif _looks_decrypted(plain):
            return plain, idx
    return None, -1


# ── Парсер Photon 18 ─────────────────────────────────────────────────
_REFRESH_COOLDOWN = 8.0
_last_refresh_attempt = 0.0


class PhotonParser:
    """Стандартный разбор потока Photon 18.

    Один UDP-датаграмм = одна Photon-датаграмма. Поля длины задают
    границы команд и сообщений: сканирование сигнатуры 0xF3 не нужно
    и не используется.
    """

    def __init__(
        self,
        on_request: Optional[Callable[[int, Dict[int, Any]], None]] = None,
        on_response: Optional[Callable[[int, int, str, Dict[int, Any]], None]] = None,
        on_event: Optional[Callable[[int, Dict[int, Any]], None]] = None,
        on_encrypted: Optional[Callable[[int, List[dict]], None]] = None,
    ):
        self.pending_segments: Dict[int, Dict[str, Any]] = {}
        self.segment_order: List[int] = []
        self.on_request = on_request
        self.on_response = on_response
        self.on_event = on_event
        self.on_encrypted = on_encrypted
        self.stats: Dict[str, int] = {
            "datagrams": 0,
            "bytes": 0,
            "commands": 0,
            "messages": 0,
            "events": 0,
            "requests": 0,
            "responses": 0,
            "encrypted": 0,
            "encrypted_ok": 0,
            "encrypted_fail": 0,
            "json_records": 0,
            "fragments": 0,
            "fragments_ok": 0,
            "malformed": 0,
        }

    def _stat(self, name: str, n: int = 1) -> None:
        self.stats[name] = self.stats.get(name, 0) + n

    def reset_stats(self) -> None:
        for name in self.stats:
            self.stats[name] = 0

    def get_stats(self) -> Dict[str, int]:
        return dict(self.stats)

    def receive_packet(self, payload: bytes) -> bool:
        return self._receive_datagram(payload)

    def receive_datagram(self, payload: bytes) -> bool:
        return self._receive_datagram(payload)

    def _receive_datagram(self, payload: bytes) -> bool:
        self._stat("datagrams")
        self._stat("bytes", len(payload))
        if len(payload) < PHOTON_HEADER_LENGTH:
            self._stat("malformed")
            return False

        flags = payload[2]
        command_count = payload[3]
        if command_count == 0:
            self._stat("malformed")
            return False

        if flags == FLAG_ENCRYPTED:
            return self._handle_encrypted_packet(payload)

        offset = PHOTON_HEADER_LENGTH
        if flags == FLAG_CRC_ENABLED:
            if not self._available(payload, offset, CRC_FIELD_LENGTH):
                self._stat("malformed")
                return False
            crc = struct.unpack(">I", payload[offset : offset + 4])[0]
            offset += CRC_FIELD_LENGTH
            crc_payload = bytearray(payload)
            for i in range(PHOTON_HEADER_LENGTH, offset):
                crc_payload[i] = 0
            if crc != self._calculate_crc(bytes(crc_payload)):
                self._stat("malformed")
                return False

        for _ in range(command_count):
            offset, ok = self._handle_command(payload, offset)
            if not ok:
                self._stat("malformed")
                return False

        if offset != len(payload):
            self._stat("malformed")
            return False
        return True

    def _handle_encrypted_packet(self, payload: bytes) -> bool:
        plain = self._decrypt_with_refresh(payload[PHOTON_HEADER_LENGTH:], None)
        if plain is None:
            return False
        rebuilt = bytearray(payload[:PHOTON_HEADER_LENGTH])
        rebuilt[2] = 0x00
        rebuilt += plain
        return self._receive_datagram(bytes(rebuilt))

    def _decrypt_with_refresh(self, data: bytes, msg_low: Optional[int]):
        global _keys_ok_since, _last_refresh_attempt
        plain, idx = _decrypt_body_idx(data, msg_low)
        if plain is not None:
            _keys_ok_since = time.monotonic()
            self._promote_key(idx)
            return plain
        now = time.monotonic()
        if _keys_ok_since is not None and now - _keys_ok_since < _REFRESH_COOLDOWN:
            return None
        if now - _last_refresh_attempt < _REFRESH_COOLDOWN:
            return None
        _last_refresh_attempt = now
        if refresh_keys():
            plain, idx = _decrypt_body_idx(data, msg_low)
            if plain is not None:
                _keys_ok_since = now
                self._promote_key(idx)
                return plain
        return None

    @staticmethod
    def _promote_key(idx: int) -> None:
        if 0 < idx < len(_ENCRYPTION_KEYS):
            _ENCRYPTION_KEYS.insert(0, _ENCRYPTION_KEYS.pop(idx))

    def _handle_command(self, src: bytes, offset: int):
        if not self._available(src, offset, COMMAND_HEADER_LENGTH):
            return offset, False
        cmd_type = src[offset]
        cmd_len = struct.unpack(">I", src[offset + 4 : offset + 8])[0]
        if cmd_len < COMMAND_HEADER_LENGTH or not self._available(src, offset, cmd_len):
            return offset, False

        self._stat("commands")
        body_off = offset + COMMAND_HEADER_LENGTH
        body_len = cmd_len - COMMAND_HEADER_LENGTH
        if cmd_type in (CMD_SEND_RELIABLE, CMD_SEND_UNRELIABLE):
            if cmd_type == CMD_SEND_UNRELIABLE:
                if body_len < 4:
                    return offset + cmd_len, False
                body_off += 4
                body_len -= 4
            self._handle_reliable_message(src[body_off : body_off + body_len])
        elif cmd_type == CMD_SEND_FRAGMENT:
            self._handle_fragment(src, body_off, body_len)
        return offset + cmd_len, True

    def _handle_reliable_message(self, body: bytes) -> None:
        if len(body) < 2:
            self._stat("malformed")
            return
        magic = body[0]
        msg_type = body[1]
        if magic not in (0xF3, 0x01):
            self._stat("malformed")
            return
        self._stat("messages")
        low = msg_type & 0x7F
        if msg_type & 0x80:
            self._stat("encrypted")
            self._handle_encrypted_message(body[2:], low)
        else:
            self._dispatch_message(low, body[2:])

    def _handle_encrypted_message(self, data: bytes, msg_low: int) -> None:
        plain = self._decrypt_with_refresh(data, msg_low)
        if plain is None:
            self._stat("encrypted_fail")
            return
        self._stat("encrypted_ok")
        self._dispatch_encrypted_plain(plain, msg_low)

    def _dispatch_message(self, low: int, data: bytes) -> None:
        if low in (MSG_REQUEST, 6):
            op, params, ok = _parse_request(data)
            if not ok:
                self._stat("malformed")
                return
        elif low in (MSG_RESPONSE, MSG_RESPONSE_ALT):
            op, rc, dbg, params, ok = _parse_response(data)
            if not ok:
                self._stat("malformed")
                return
            self._stat("responses")
            records = [r for r in _extract_json_records(data, params) if isinstance(r, dict)]
            if records and self.on_encrypted:
                self._stat("json_records", len(records))
                self.on_encrypted(_op_from_message(low, op, params), records)
                return
            if self.on_response:
                self.on_response(_op_from_message(low, op, params), rc, dbg, params)
            return
        elif low == MSG_EVENT:
            op, params, ok = _parse_event(data)
            if not ok:
                self._stat("malformed")
                return
            self._stat("events")
            records = [r for r in _extract_json_records(data, params) if isinstance(r, dict)]
            if records and self.on_encrypted:
                self._stat("json_records", len(records))
                self.on_encrypted(_op_from_message(low, op, params), records)
                return
            if self.on_event:
                self.on_event(_op_from_message(low, op, params), params)
            return
        else:
            return

        self._stat("requests")
        records = [r for r in _extract_json_records(data, params) if isinstance(r, dict)]
        if records and self.on_encrypted:
            self._stat("json_records", len(records))
            self.on_encrypted(_op_from_message(low, op, params), records)
            return
        if self.on_request:
            self.on_request(_op_from_message(low, op, params), params)

    def _dispatch_encrypted_plain(self, plain: bytes, low: int) -> None:
        op = None
        rc = 0
        dbg = ""
        params: Dict[int, Any] = {}
        ok = False
        if low == MSG_EVENT:
            op, params, ok = _parse_event(plain)
        elif low in (MSG_REQUEST, 6):
            op, params, ok = _parse_request(plain)
        elif low in (MSG_RESPONSE, MSG_RESPONSE_ALT):
            op, rc, dbg, params, ok = _parse_response(plain)

        if low == MSG_EVENT:
            self._stat("events")
        elif low in (MSG_REQUEST, 6):
            self._stat("requests")
        elif low in (MSG_RESPONSE, MSG_RESPONSE_ALT):
            self._stat("responses")

        records = [r for r in _extract_json_records(plain, params if ok else None)
                   if isinstance(r, dict)]
        if records and self.on_encrypted:
            self._stat("json_records", len(records))
            self.on_encrypted(_op_from_message(low, op, params), records)
            return

        if not ok:
            params = {}
            if plain and plain[0] == 1:
                try:
                    params = deserialize_parameter_table(plain[1:])
                except Exception:
                    params = {}
            if not params:
                self._stat("malformed")
                return

        code = _op_from_message(low, op, params)
        if low == MSG_EVENT:
            if self.on_event:
                self.on_event(code, params)
        elif low in (MSG_REQUEST, 6):
            if self.on_request:
                self.on_request(code, params)
        elif low in (MSG_RESPONSE, MSG_RESPONSE_ALT):
            if self.on_response:
                self.on_response(code, rc, dbg, params)

    def _handle_fragment(self, src: bytes, offset: int, body_len: int) -> None:
        if body_len < FRAGMENT_HEADER_LENGTH:
            self._stat("malformed")
            return
        self._stat("fragments")
        start_seq, frag_count, frag_num, total_len, frag_offset = struct.unpack(
            ">IIIII", src[offset : offset + FRAGMENT_HEADER_LENGTH]
        )
        frag = src[offset + FRAGMENT_HEADER_LENGTH : offset + body_len]
        if (frag_count <= 0 or frag_count > 4096 or frag_num >= frag_count
                or total_len <= 0 or total_len > MAX_SEGMENT_TOTAL_LENGTH
                or frag_offset + len(frag) > total_len):
            self._stat("malformed")
            return

        seg = self.pending_segments.get(start_seq)
        if seg is None:
            if len(self.pending_segments) >= MAX_PENDING_SEGMENTS:
                self._evict_oldest_segment()
            seg = {
                "totalLength": total_len,
                "fragCount": frag_count,
                "payload": bytearray(total_len),
                "received": set(),
            }
            self.pending_segments[start_seq] = seg
            self.segment_order.append(start_seq)

        end = frag_offset + len(frag)
        if end <= len(seg["payload"]):
            seg["payload"][frag_offset:end] = frag
            seg["received"].add(frag_num)

        if len(seg["received"]) >= frag_count:
            del self.pending_segments[start_seq]
            self._stat("fragments_ok")
            self._handle_reliable_message(bytes(seg["payload"]))

    def _evict_oldest_segment(self) -> None:
        while self.segment_order:
            oldest = self.segment_order.pop(0)
            if oldest in self.pending_segments:
                del self.pending_segments[oldest]
                return

    @staticmethod
    def _calculate_crc(data: bytes) -> int:
        key = 3988292384
        result = 0xFFFFFFFF
        for b in data:
            result ^= b
            for _ in range(8):
                if result & 1:
                    result = (result >> 1) ^ key
                else:
                    result >>= 1
        return result

    @staticmethod
    def _available(src: bytes, offset: int, count: int) -> bool:
        return 0 <= offset and offset + count <= len(src)


# Совместимость со старым именем (collect_prices.py).
_refresh_keys = refresh_keys
