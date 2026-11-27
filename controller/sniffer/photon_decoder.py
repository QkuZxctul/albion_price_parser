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
    """Разбирает таблицу параметров: compressed-count | (key | typeCode | value)*"""
    buf = io.BytesIO(data)
    count = _read_count(buf)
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
    count = _read_count(buf)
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
_last_refresh_t = 0.0   # когда последний раз запускали SDK-цикл
_REFRESH_COOLDOWN = 30.0   # минимальная пауза между SDK-циклами, с
_STALE_AFTER = 120.0       # если столько нет успешных расшифровок - ключи считаем устаревшими


def _load_keys_from_memory():
    """SDK: DriverManager сам грузит драйвер, читает ключи всех живых g80
    и выгружает драйвер."""
    try:
        from . import albion_key
    except ImportError:
        import albion_key
    dm = albion_key.DriverManager()
    try:
        keys = dm.get_keys()
        if keys:
            print(f"[KEY] ключи из памяти игры: {len(keys)}")
            return keys
        print("[KEY] g80-инстансы в памяти игры не найдены")
        return None
    except Exception as e:
        print(f"[KEY] {e}")
        return None


def refresh_keys():
    """Одна попытка: запустить SDK и перечитать ключи из памяти игры.
    Не чаще _REFRESH_COOLDOWN секунд."""
    global _ENCRYPTION_KEYS, _last_refresh_t
    now = time.monotonic()
    if now - _last_refresh_t < _REFRESH_COOLDOWN:
        return False
    _last_refresh_t = now
    try:
        keys = _load_keys_from_memory()
    except Exception as e:
        print(f"[KEY] не удалось получить ключи: {e}")
        return False
    if keys:
        _ENCRYPTION_KEYS[:] = keys
        return True
    return False


def _unpad(plain: bytes) -> bytes:
    pad = plain[-1]
    if 1 <= pad <= 16 and plain[-pad:] == bytes([pad]) * pad:
        return plain[:-pad]
    return plain


def _decrypt_body_idx(data: bytes):
    """AES-256-CBC, IV=0, PKCS#7; перебор известных ключей.
    Возвращает (тело, индекс ключа) или (None, -1)."""
    if not data:
        return None, -1
    ct = data[: len(data) - (len(data) % 16)]
    if len(ct) < 16:
        return None, -1
    for idx, key in enumerate(_ENCRYPTION_KEYS):
        try:
            plain = _unpad(AES.new(key, AES.MODE_CBC, b"\x00" * 16).decrypt(ct))
        except ValueError:
            continue
        if _looks_decrypted(plain):
            return plain, idx
    return None, -1


def _looks_decrypted(plain: bytes) -> bool:
    """JSON рынка в начале тела — сильный признак; иначе чистая
    Photon-таблица (без ERROR-маркеров мусорного разбора)."""
    if not plain:
        return False
    head = plain[:64]
    if b'{"' in head or b'["' in head:
        return True
    for cand in (plain[:400], plain[1:401]):
        try:
            params = deserialize_parameter_table(cand)
        except Exception:
            continue
        if not isinstance(params, dict) or len(params) < 2:
            continue
        if not (253 in params or 252 in params):
            continue
        op = params.get(253, params.get(252))
        if not isinstance(op, int) or not (0 <= op < 4096):
            continue
        bad = False
        for v in list(params.values())[:8]:
            if isinstance(v, str) and v.startswith("ERROR"):
                bad = True
                break
            if isinstance(v, list):
                if any(isinstance(x, str) and str(x).startswith("ERROR") for x in v[:8]):
                    bad = True
                    break
        if not bad:
            return True
    return False


def _extract_op_code(plain: bytes, msg_low: int) -> int:
    """Код операции зашифрованного сообщения.

    Тело = [0x01][...] Формат зависит от типа:
    - события (wire=4): [01][таблица параметров] — настоящий код лежит
      в параметре 252 (например, 602);
    - ответы (wire=3, рынок): [01][заголовок 10 Б: ret-code, метки
      времени...][JSON-записи] — код операции в теле отсутствует,
      возвращается тип сообщения (2=request, 3=response, 4=event).
    """
    try:
        if plain and plain[0] == 1 and len(plain) > 2:
            params = deserialize_parameter_table(plain[1:])
            if isinstance(params, dict):
                op = params.get(253, params.get(252))
                if isinstance(op, int) and 0 <= op < 65536:
                    return op
    except Exception:
        pass
    return msg_low


def _extract_json_records(plain: bytes):
    """Серия JSON-словарей из расшифрованного тела."""
    import json as _json
    records = []
    idx = plain.find(b'{"')
    if idx < 0:
        idx = plain.find(b'["')
    if idx < 0 or idx > 64:
        return records
    dec = _json.JSONDecoder()
    text = plain[idx:].decode("utf-8", errors="ignore")
    pos = 0
    while pos < len(text) and len(records) < 100000:
        brace = text.find("{", pos)
        if brace < 0:
            break
        try:
            obj, end = dec.raw_decode(text, brace)
            records.append(obj)
            pos = end
        except ValueError:
            pos = brace + 1
    return records


# ── Парсер Photon ────────────────────────────────────────────────────
# ── Зашифрованные сообщения нового конверта (f3 8X) ──────────────────
# После большого патча датаграммы сервера начинаются с 00 00 00, а
# рыночные сообщения приходят записями f3 + (0x80|wire): f3 82/83/84.
# После расшифровки это тела старого формата
# [01][заголовок 10Б: 00 00, 08 04 00, константа 47 32][JSON-лоты].
# AES-256-CBC, IV=0. Ключ лежит в памяти игры в managed byte[32]
# (несколько копий); старое место (g80+0x48) после патча пусто, поэтому
# ключ ищется сканом памяти (один раз за сессию игры).

_F83_HDR = b"\x01\x00\x00\x08\x04\x00G2"   # первые 8Б расшифрованного тела
_f83_key = None            # рабочий ключ (после первого успеха)
_f83_key_cands = []        # кандидаты из последнего скана памяти
_f83_key_t = 0.0           # когда сканили память
_F83_KEY_RESCAN = 30.0     # пауза между сканами памяти, с


def _scan_f83_key_candidates():
    """Скан памяти игры: все managed byte[32] с высокой энтропией."""
    global _f83_key_cands, _f83_key_t
    _f83_key_t = time.monotonic()
    try:
        from . import albion_key
    except ImportError:
        import albion_key
    try:
        dm = albion_key.DriverManager()
        dm.load_driver()
    except Exception as e:
        print(f"[ENC] драйвер недоступен: {e}")
        _f83_key_cands = []
        return
    # ВАЖНО: драйвер НЕ выгружаем - он остаётся загруженным до конца сессии.
    # Повторные load/unload после скана byte[32] однажды повесили выгрузку
    # (STOP_PENDING навсегда); держим загруженным, как в старом флоу снифера.
    try:
        drv = albion_key._DeviceTransport()
        pid = albion_key.find_pid_by_name(albion_key.GAME_EXE)
        if not pid:
            print("[ENC] игра не запущена")
            _f83_key_cands = []
            return
        matches = drv.scan_memory(
            struct.pack("<I", 32), pid,
            filter_code=albion_key.SCAN_FILTER_PRIV_RW, align8=True)
        # matches отсортированы по адресу: склеиваем близкие в спаны и
        # читаем кусками по 64 КБ одним IOCTL, чтобы не делать 65k чтений
        cands_set = set()
        spans = []
        span_start = None
        prev = None
        for m in matches:
            if span_start is None:
                span_start = m
            elif m - prev > 4096:
                spans.append((span_start, prev + 40))
                span_start = m
            prev = m
        if span_start is not None:
            spans.append((span_start, prev + 40))
        mi = 0
        n_matches = len(matches)
        for s, e in spans:
            pos = s
            while pos < e:
                chunk_end = min(e, pos + 65536)
                data = drv.try_read(pid, pos, chunk_end - pos)
                if data:
                    while mi < n_matches and matches[mi] < pos:
                        mi += 1
                    while mi < n_matches and matches[mi] < chunk_end:
                        m = matches[mi]
                        off = m - pos + 8
                        if off + 32 <= len(data):
                            blob = data[off:off + 32]
                            if sum(1 for b in blob if b) >= 24:
                                cands_set.add(blob)
                        mi += 1
                pos = chunk_end
        _f83_key_cands = list(cands_set)
        print(f"[ENC] кандидатов-ключей из памяти: {len(_f83_key_cands)}")
    except Exception as e:
        print(f"[ENC] скан не удался: {e}")
        _f83_key_cands = []


def _decrypt_f83_body(body: bytes):
    """Расшифровка тела записи f3 8X: AES-256-CBC (IV=0), PKCS#7.
    Возвращает открытый текст или None (ключ не подошёл/не найден)."""
    global _f83_key
    ct = body[: (len(body) // 16) * 16]
    if len(ct) < 32:
        return None
    now = time.monotonic()
    if _f83_key is None and not _f83_key_cands and             now - _f83_key_t >= _F83_KEY_RESCAN:
        _scan_f83_key_candidates()
    for key in ([_f83_key] if _f83_key else []) + _f83_key_cands:
        try:
            pt = AES.new(key, AES.MODE_CBC, b"\x00" * 16).decrypt(ct)
        except ValueError:
            continue
        if pt[:8] == _F83_HDR:
            _f83_key = key
            return _unpad(pt)
    return None


class PhotonParser:
    def __init__(
        self,
        on_request: Optional[Callable[[int, Dict[int, Any]], None]] = None,
        on_response: Optional[Callable[[int, int, str, Dict[int, Any]], None]] = None,
        on_event: Optional[Callable[[int, Dict[int, Any]], None]] = None,
        on_encrypted: Optional[Callable[[int, List[dict]], None]] = None,
    ):
        self.pending_segments: Dict[int, Dict[str, Any]] = {}
        self.segment_order: list[int] = []
        self.on_request = on_request
        self.on_response = on_response
        self.on_event = on_event
        # вызывается списком уже расшифрованных и распарсенных JSON-словарей
        self.on_encrypted = on_encrypted

    def receive_packet(self, payload: bytes) -> bool:
        if len(payload) < PHOTON_HEADER_LENGTH:
            return False

        # Новый конверт (после большого патча): серверные датаграммы
        # начинаются с 00 00 00. Внутри - записи f3 + [04|0x80|wire];
        # зашифрованные (f3 8X) несут старые JSON-тела -> on_encrypted.
        if payload[0] == 0x00 and payload[1:3] == b"\x00\x00":
            starts = [i for i in range(len(payload) - 2)
                      if payload[i] == 0xF3 and
                      (payload[i + 1] == 0x04 or payload[i + 1] & 0x80)]
            for a, b in zip(starts, starts[1:] + [len(payload)]):
                if not payload[a + 1] & 0x80:
                    continue
                wire = payload[a + 1] & 0x7F
                plain = _decrypt_f83_body(payload[a + 2:b])
                if plain is not None:
                    self._dispatch_encrypted_plain(plain, wire)
            return True

        peer_id, challenge, ok = self._get_packet_identity(payload, 0)
        if not ok:
            return False

        first_len, is_terminal_encrypted, ok = self._get_packet_length(payload, 0)
        if not ok:
            return False

        if is_terminal_encrypted or first_len == len(payload):
            return self._receive_single_packet(payload)

        ranges = [(0, first_len)]
        off = first_len
        framing_ok = True

        while off < len(payload):
            if not self._matches_identity(payload, off, peer_id, challenge):
                framing_ok = False
                break
            length, is_terminal, valid = self._get_packet_length(payload, off)
            if not valid:
                framing_ok = False
                break
            ranges.append((off, length))
            off += length
            if is_terminal:
                break

        success = framing_ok
        for offset, length in ranges:
            if not self._receive_single_packet(payload[offset : offset + length]):
                success = False
        return success

    def _receive_single_packet(self, payload: bytes) -> bool:
        if len(payload) < PHOTON_HEADER_LENGTH:
            return False

        offset = 2  # peerId (2 bytes)
        flags = payload[offset]
        offset += 1
        command_count = payload[offset]
        offset += 1
        offset += 8  # timestamp (4) + challenge (4)

        if flags == FLAG_ENCRYPTED:
            self._handle_encrypted_packet(payload)
            return False

        if flags == FLAG_CRC_ENABLED:
            if not self._available(payload, offset, CRC_FIELD_LENGTH):
                return False
            crc = struct.unpack(">I", payload[offset : offset + 4])[0]
            offset += CRC_FIELD_LENGTH
            crc_payload = bytearray(payload)
            for i in range(PHOTON_HEADER_LENGTH, PHOTON_HEADER_LENGTH + CRC_FIELD_LENGTH):
                crc_payload[i] = 0
            if crc != self._calculate_crc(bytes(crc_payload)):
                return False

        for _ in range(command_count):
            new_offset, ok = self._handle_command(payload, offset)
            if not ok:
                return False
            offset = new_offset

        return offset == len(payload)

    def _handle_encrypted_packet(self, payload: bytes) -> None:
        """FLAG_ENCRYPTED-датаграмма: тело после 12Б-заголовка шифруется целиком."""
        plain = self._decrypt_with_refresh(payload[PHOTON_HEADER_LENGTH:])
        if plain is None:
            return
        rebuilt = bytearray(payload[:PHOTON_HEADER_LENGTH])
        rebuilt[2] = 0x00
        rebuilt += plain
        self._receive_single_packet(bytes(rebuilt))

    def _decrypt_with_refresh(self, data: bytes):
        """Расшифровка; SDK-цикл за новыми ключами - только если ключи
        реально не работают (не чаще _REFRESH_COOLDOWN).
        Сработавший ключ перемещается в начало списка - следующие
        пакеты расшифровываются с первой попытки."""
        plain, idx = _decrypt_body_idx(data)
        if plain is not None:
            global _keys_ok_since
            _keys_ok_since = time.monotonic()
            self._promote_key(idx)
            return plain
        # ключи не взяли этот пакет. Если свежими ключами уже что-то
        # расшифровывалось - это просто не-рыночное зашифрованное сообщение,
        # память игры не дёргаем.
        now = time.monotonic()
        if _keys_ok_since is not None and (now - _keys_ok_since) < _STALE_AFTER:
            return None
        if refresh_keys():
            plain, idx = _decrypt_body_idx(data)
            if plain is not None:
                _keys_ok_since = now
                self._promote_key(idx)
                return plain
        return None

    @staticmethod
    def _promote_key(idx: int) -> None:
        """Поднять сработавший ключ в начало _ENCRYPTION_KEYS."""
        if 0 < idx < len(_ENCRYPTION_KEYS):
            _ENCRYPTION_KEYS.insert(0, _ENCRYPTION_KEYS.pop(idx))

    def _handle_command(self, src: bytes, offset: int) -> Tuple[int, bool]:
        if not self._available(src, offset, COMMAND_HEADER_LENGTH):
            return offset, False

        cmd_type = src[offset]
        offset += 1
        offset += 1  # channelId
        offset += 1  # commandFlags
        offset += 1  # reserved byte
        cmd_len = struct.unpack(">I", src[offset : offset + 4])[0]
        offset += 4
        offset += 4  # reliableSequenceNumber
        cmd_len -= COMMAND_HEADER_LENGTH

        if cmd_len < 0 or not self._available(src, offset, cmd_len):
            return offset, False

        if cmd_type == CMD_DISCONNECT:
            return offset + cmd_len, True
        if cmd_type == CMD_SEND_UNRELIABLE:
            if cmd_len < 4:
                return offset + cmd_len, False
            offset += 4
            cmd_len -= 4
            new_offset, _ = self._handle_send_reliable(src, offset, cmd_len)
            return new_offset, True
        if cmd_type == CMD_SEND_RELIABLE:
            new_offset, _ = self._handle_send_reliable(src, offset, cmd_len)
            return new_offset, True
        if cmd_type == CMD_SEND_FRAGMENT:
            return self._handle_send_fragment(src, offset, cmd_len), True

        return offset + cmd_len, True

    def _handle_send_reliable(self, src: bytes, offset: int, cmd_len: int) -> Tuple[int, bool]:
        if cmd_len < 2 or not self._available(src, offset, cmd_len):
            return offset + cmd_len, False

        offset += 1  # signalByte
        msg_type = src[offset]
        offset += 1
        cmd_len -= 2

        if not self._available(src, offset, cmd_len):
            return offset + cmd_len, False

        if msg_type & 0x80:
            # wire-байт: бит 0x80 = тело зашифровано, младшие 7 бит = тип (2/3/4)
            self._handle_encrypted_message(src, offset, cmd_len, msg_type & 0x7F)
            return offset + cmd_len, True

        data = src[offset : offset + cmd_len]
        offset += cmd_len

        if msg_type == MSG_REQUEST:
            self._dispatch_request(data)
        elif msg_type in (MSG_RESPONSE, MSG_RESPONSE_ALT):
            self._dispatch_response(data)
        elif msg_type == MSG_EVENT:
            self._dispatch_event(data)

        return offset, True

    def _handle_encrypted_message(self, src: bytes, offset: int, cmd_len: int, msg_low: int) -> None:
        """Зашифрованное сообщение: тело после signalByte/wire — шифротекст."""
        data = src[offset : offset + cmd_len]
        plain = self._decrypt_with_refresh(data)
        if plain is None:
            return  # ключей нет — пакет пропускается (без очереди)
        self._dispatch_encrypted_plain(plain, msg_low)

    def _dispatch_encrypted_plain(self, plain: bytes, msg_low: int) -> None:
        """Открытый текст зашифрованного сообщения -> коллбэки."""
        op_code = _extract_op_code(plain, msg_low)

        records = _extract_json_records(plain)
        if records and self.on_encrypted:
            try:
                self.on_encrypted(op_code, records)
            except Exception:
                pass
            return

        # не-JSON тело (мелкие Photon-таблицы) — обычный диспетчер
        params = None
        for cand in (plain, plain[1:] if len(plain) > 1 else b""):
            try:
                parsed = deserialize_parameter_table(cand)
                if isinstance(parsed, dict) and parsed and (253 in parsed or 252 in parsed):
                    params = parsed
                    break
            except Exception:
                continue
        if params is None:
            return
        try:
            if msg_low == MSG_REQUEST:
                if self.on_request:
                    self.on_request(params.get(253), params)
            elif msg_low in (MSG_RESPONSE, MSG_RESPONSE_ALT):
                if self.on_response:
                    self.on_response(params.get(253), 0, "", params)
            elif msg_low == MSG_EVENT:
                if self.on_event:
                    self.on_event(params.get(252), params)
        except Exception:
            pass

    def _dispatch_request(self, data: bytes) -> None:
        if len(data) < 1:
            return
        params = deserialize_parameter_table(data[1:])
        op_code = params.get(253)
        if self.on_request:
            self.on_request(op_code, params)

    def _dispatch_response(self, data: bytes) -> None:
        if len(data) < 3:
            return
        op_code = data[0]
        return_code = struct.unpack("<h", data[1:3])[0]

        buf = io.BytesIO(data[3:])
        debug_msg = ""
        if buf.getbuffer().nbytes - buf.tell() > 0:
            tc_b = buf.read(1)
            if tc_b:
                val = _deserialize(buf, tc_b[0])
                if isinstance(val, str):
                    debug_msg = val
                elif isinstance(val, list) and all(isinstance(x, str) for x in val):
                    # Albion иногда кладёт сюда массив строк (данные рынка)
                    params = {0: val}
                    if self.on_response:
                        self.on_response(op_code, return_code, "", params)
                    return

        params = _read_parameter_table_from_buf(buf)
        op_code = params.get(253)
        if self.on_response:
            self.on_response(op_code, return_code, debug_msg, params)

    def _dispatch_event(self, data: bytes) -> None:
        if len(data) < 1:
            return
        params = deserialize_parameter_table(data[1:])
        code = params.get(252)
        if self.on_event:
            self.on_event(code, params)

    def _handle_send_fragment(self, src: bytes, offset: int, cmd_len: int) -> int:
        if cmd_len < FRAGMENT_HEADER_LENGTH or not self._available(src, offset, FRAGMENT_HEADER_LENGTH):
            return offset + cmd_len

        start_seq = struct.unpack(">I", src[offset : offset + 4])[0]
        offset += 4
        cmd_len -= 4
        offset += 4  # fragmentCount
        cmd_len -= 4
        offset += 4  # fragmentNumber
        cmd_len -= 4
        total_len = struct.unpack(">I", src[offset : offset + 4])[0]
        offset += 4
        cmd_len -= 4
        frag_offset = struct.unpack(">I", src[offset : offset + 4])[0]
        offset += 4
        cmd_len -= 4
        frag_len = cmd_len

        if frag_len < 0 or not self._available(src, offset, frag_len):
            return offset + frag_len

        if start_seq not in self.pending_segments:
            if total_len <= 0 or total_len > MAX_SEGMENT_TOTAL_LENGTH:
                return offset + frag_len
            if len(self.pending_segments) >= MAX_PENDING_SEGMENTS:
                self._evict_oldest_segment()
            self.pending_segments[start_seq] = {
                "totalLength": total_len,
                "bytesWritten": 0,
                "payload": bytearray(total_len),
            }
            self.segment_order.append(start_seq)

        seg = self.pending_segments[start_seq]
        end = frag_offset + frag_len
        if end <= len(seg["payload"]):
            seg["payload"][frag_offset:end] = src[offset : offset + frag_len]
        offset += frag_len
        seg["bytesWritten"] += frag_len

        if seg["bytesWritten"] >= seg["totalLength"]:
            del self.pending_segments[start_seq]
            self._handle_send_reliable(bytes(seg["payload"]), 0, len(seg["payload"]))

        return offset

    def _evict_oldest_segment(self) -> None:
        while self.segment_order:
            oldest = self.segment_order.pop(0)
            if oldest in self.pending_segments:
                del self.pending_segments[oldest]
                return

    # ── Вспомогательные методы ──────────────────────────────────────
    @staticmethod
    def _get_packet_identity(payload: bytes, offset: int) -> Tuple[int, int, bool]:
        if not PhotonParser._available(payload, offset, PHOTON_HEADER_LENGTH):
            return 0, 0, False
        peer_id = struct.unpack(">h", payload[offset : offset + 2])[0]
        challenge = struct.unpack(">i", payload[offset + 8 : offset + 12])[0]
        return peer_id, challenge, True

    @staticmethod
    def _matches_identity(payload: bytes, offset: int, expected_peer_id: int, expected_challenge: int) -> bool:
        peer_id, challenge, ok = PhotonParser._get_packet_identity(payload, offset)
        return ok and peer_id == expected_peer_id and challenge == expected_challenge

    @staticmethod
    def _get_packet_length(payload: bytes, offset: int) -> Tuple[int, bool, bool]:
        if not PhotonParser._available(payload, offset, PHOTON_HEADER_LENGTH):
            return 0, False, False

        flags = payload[offset + 2]
        if flags == FLAG_ENCRYPTED:
            return len(payload) - offset, True, True

        header_len = PHOTON_HEADER_LENGTH
        if flags == FLAG_CRC_ENABLED:
            header_len += CRC_FIELD_LENGTH

        if not PhotonParser._available(payload, offset, header_len):
            return 0, False, False

        command_count = payload[offset + 3]
        if command_count == 0:
            return 0, False, False

        cmd_offset = offset + header_len
        for _ in range(command_count):
            if not PhotonParser._available(payload, cmd_offset, COMMAND_HEADER_LENGTH):
                return 0, False, False
            cmd_len = struct.unpack(">I", payload[cmd_offset + 4 : cmd_offset + 8])[0]
            if cmd_len < COMMAND_HEADER_LENGTH or not PhotonParser._available(payload, cmd_offset, cmd_len):
                return 0, False, False
            cmd_offset += cmd_len

        length = cmd_offset - offset
        if length < header_len:
            return 0, False, False
        return length, False, True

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
