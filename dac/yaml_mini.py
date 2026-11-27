"""Minimal YAML subset: block mappings, block lists, inline lists, scalars.

Unsupported syntax (flow mappings, anchors, block scalars, tabs, duplicate keys)
raises YamlError rather than being guessed at.
"""
import json
import re

__all__ = ["YamlError", "loads", "dumps"]


class YamlError(ValueError):
    pass


_INT = re.compile(r"^-?\d+$")
_KV = re.compile(r"^([A-Za-z0-9_.\-]+):(?:\s+(.*))?$")


def _strip_comment(s):
    q = None
    skip = False
    for i, ch in enumerate(s):
        if skip:
            skip = False
        elif q:
            if ch == "\\" and q == '"':
                skip = True
            elif ch == q:
                q = None
        elif ch in "\"'" and (i == 0 or s[i - 1] in " [,:"):
            q = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i].rstrip()
    return s.rstrip()


def _split_inline(inner):
    parts, cur, q, skip = [], [], None, False
    for i, ch in enumerate(inner):
        if skip:
            cur.append(ch)
            skip = False
        elif q:
            cur.append(ch)
            if ch == "\\" and q == '"':
                skip = True
            elif ch == q:
                q = None
        elif ch in "\"'" and not "".join(cur).strip():
            q = ch
            cur.append(ch)
        elif ch == ",":
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if q:
        raise YamlError("unterminated quote in inline list")
    parts.append("".join(cur))
    return parts


def _scalar(tok):
    t = tok.strip()
    if t == "":
        return None
    c = t[0]
    if c == '"':
        try:
            v = json.loads(t)
        except ValueError:
            raise YamlError("bad double-quoted string: %s" % t)
        if not isinstance(v, str):
            raise YamlError("bad double-quoted string: %s" % t)
        return v
    if c == "'":
        if len(t) < 2 or t[-1] != "'":
            raise YamlError("unterminated single-quoted string: %s" % t)
        return t[1:-1].replace("''", "'")
    if c == "[":
        if t[-1] != "]":
            raise YamlError("unterminated inline list: %s" % t)
        inner = t[1:-1]
        if not inner.strip():
            return []
        out = []
        for p in _split_inline(inner):
            p = p.strip()
            if p[:1] in "[{":
                raise YamlError("nested inline structures unsupported: %s" % t)
            out.append(_scalar(p))
        return out
    if c in "{&*!|>%@`":
        raise YamlError("unsupported syntax: %s" % t)
    if t in ("true", "false"):
        return t == "true"
    if t in ("null", "~"):
        return None
    if _INT.match(t):
        return int(t)
    return t


def _is_dash(content):
    return content == "-" or content.startswith("- ")


def _block(lines, i, indent):
    if _is_dash(lines[i][1]):
        return _list(lines, i, indent)
    return _mapping(lines, i, indent)


def _list(lines, i, indent):
    out = []
    while i < len(lines) and lines[i][0] == indent and _is_dash(lines[i][1]):
        _, content, n = lines[i]
        rest = content[1:].strip()
        if _is_dash(rest):
            raise YamlError("line %d: nested list on one line unsupported" % n)
        if rest == "":
            if i + 1 < len(lines) and lines[i + 1][0] > indent:
                v, i = _block(lines, i + 1, lines[i + 1][0])
                out.append(v)
            else:
                out.append(None)
                i += 1
        elif _KV.match(rest):
            col = indent + len(content) - len(content[1:].lstrip())
            lines[i] = [col, rest, n]
            v, i = _mapping(lines, i, col)
            out.append(v)
        else:
            out.append(_scalar(rest))
            i += 1
    if i < len(lines) and lines[i][0] > indent:
        raise YamlError("line %d: unexpected indentation" % lines[i][2])
    return out, i


def _mapping(lines, i, indent):
    out = {}
    while i < len(lines) and lines[i][0] == indent:
        _, content, n = lines[i]
        if _is_dash(content):
            raise YamlError("line %d: unexpected list item" % n)
        m = _KV.match(content)
        if not m:
            raise YamlError("line %d: expected 'key: value'" % n)
        key, val = m.group(1), (m.group(2) or "")
        if key in out:
            raise YamlError("line %d: duplicate key %r" % (n, key))
        if val == "":
            if i + 1 < len(lines) and lines[i + 1][0] > indent:
                v, i = _block(lines, i + 1, lines[i + 1][0])
            else:
                v = None
                i += 1
        else:
            try:
                v = _scalar(val)
            except YamlError as e:
                raise YamlError("line %d: %s" % (n, e))
            i += 1
        out[key] = v
    if i < len(lines) and lines[i][0] > indent:
        raise YamlError("line %d: unexpected indentation" % lines[i][2])
    return out, i


def loads(text):
    lines = []
    # split on \n only: str.splitlines also breaks on U+2028, U+0085, \x0c inside quoted text
    for n, raw in enumerate(text.split("\n"), 1):
        raw = raw.rstrip("\r")
        lead = raw[: len(raw) - len(raw.lstrip())]
        if "\t" in lead:
            raise YamlError("line %d: tab indentation" % n)
        s = _strip_comment(raw)
        if not s.strip():
            continue
        lines.append([len(s) - len(s.lstrip(" ")), s.strip(), n])
    if not lines:
        raise YamlError("empty document")
    try:
        val, i = _block(lines, 0, lines[0][0])
    except RecursionError:
        raise YamlError("nesting too deep")
    if i != len(lines):
        raise YamlError("line %d: unexpected content" % lines[i][2])
    return val


def _inline(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if v is None:
        return "null"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list) and all(not isinstance(x, (dict, list)) for x in v):
        return "[" + ", ".join(_inline(x) for x in v) + "]"
    raise TypeError("cannot dump %r" % (v,))


def _dump(o, ind):
    pad = " " * ind
    out = []
    if isinstance(o, dict):
        if not o:
            raise TypeError("cannot dump empty mapping")
        for k, v in o.items():
            if isinstance(v, dict):
                out.append("%s%s:" % (pad, k))
                out += _dump(v, ind + 2)
            elif isinstance(v, list) and v and any(isinstance(x, (dict, list)) for x in v):
                out.append("%s%s:" % (pad, k))
                out += _dump(v, ind + 2)
            else:
                out.append("%s%s: %s" % (pad, k, _inline(v)))
    elif isinstance(o, list):
        for x in o:
            if not isinstance(x, dict):
                raise TypeError("block lists must hold mappings")
            sub = _dump(x, ind + 2)
            out.append(pad + "- " + sub[0][ind + 2:])
            out += sub[1:]
    else:
        raise TypeError("cannot dump %r" % (o,))
    return out


def dumps(obj):
    return "\n".join(_dump(obj, 0)) + "\n"
