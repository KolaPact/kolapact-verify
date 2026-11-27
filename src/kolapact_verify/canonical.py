"""Canonical JSON (RFC 8785) for the subset KolaPact's records use: objects with ASCII keys, arrays,
strings, booleans, null and integers that JavaScript represents exactly. Floats are refused, so the
bytes come out the same in every language."""

import json

MAX_SAFE_INTEGER = (1 << 53) - 1

_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


class NotCanonical(ValueError):
    pass


def dumps(value) -> bytes:
    out = []
    _write(value, out)
    return "".join(out).encode("utf-8")


def loads(data: bytes):
    """Parses JSON that must already be canonical, so a stored record is checked exactly as received."""
    value = json.loads(data, parse_float=_refuse_float, parse_constant=_refuse_float)
    if dumps(value) != data:
        raise NotCanonical("not canonical JSON")
    return value


def _refuse_float(text):
    raise NotCanonical(f"only integers are allowed, not {text}")


def _write(value, out):
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        if not -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
            raise NotCanonical("integer out of the safe range")
        out.append(str(value))
    elif isinstance(value, float):
        raise NotCanonical("only integers are allowed")
    elif isinstance(value, str):
        _write_string(value, out)
    elif isinstance(value, (list, tuple)):
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _write(item, out)
        out.append("]")
    elif isinstance(value, dict):
        keys = list(value)
        for key in keys:
            if not isinstance(key, str) or not key.isascii():
                raise NotCanonical(f"non-ASCII key {key!r}")
        out.append("{")
        # For ASCII keys, code point order is the UTF-16 order RFC 8785 asks for.
        for i, key in enumerate(sorted(keys)):
            if i:
                out.append(",")
            _write_string(key, out)
            out.append(":")
            _write(value[key], out)
        out.append("}")
    else:
        raise NotCanonical(f"unsupported value {value!r}")


def _write_string(s, out):
    out.append('"')
    for c in s:
        if c in _ESCAPES:
            out.append(_ESCAPES[c])
        elif ord(c) < 0x20:
            out.append(f"\\u{ord(c):04x}")
        else:
            out.append(c)
    out.append('"')
