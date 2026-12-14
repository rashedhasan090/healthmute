"""Tiny YAML subset parser (maps, block/inline lists, scalars) for compose files."""
import json, re


def _scalar(s):
    s = s.strip()
    if s.startswith("[") or s.startswith("{"):
        try:
            return json.loads(s)
        except ValueError:
            return [x.strip().strip("'\"") for x in s.strip("[]").split(",") if x.strip()]
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        return s[1:-1]
    if s in ("true", "True"):
        return True
    if s in ("false", "False"):
        return False
    return s


def _strip_comment(line):
    out, q = [], None
    for i, ch in enumerate(line):
        if q:
            if ch == q:
                q = None
        elif ch in "'\"":
            q = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def loads(text):
    lines = []
    for raw in text.splitlines():
        l = _strip_comment(raw)
        if l.strip() and l.strip() != "---":
            lines.append((len(l) - len(l.lstrip()), l.strip()))
    pos = [0]

    def block(indent):
        if pos[0] >= len(lines):
            return None
        if lines[pos[0]][1].startswith("- "):
            res = []
            while pos[0] < len(lines) and lines[pos[0]][0] == indent and lines[pos[0]][1].startswith("- "):
                body = lines[pos[0]][1][2:].strip()
                pos[0] += 1
                if re.match(r"^[\w.\-]+:( |$)", body) and not body.startswith(("'", '"')):
                    k, _, v = body.partition(":")
                    item = {k: _scalar(v) if v.strip() else None}
                    while pos[0] < len(lines) and lines[pos[0]][0] > indent:
                        item.update(block(lines[pos[0]][0]) or {})
                    res.append(item)
                else:
                    res.append(_scalar(body))
            return res
        res = {}
        while pos[0] < len(lines) and lines[pos[0]][0] == indent and not lines[pos[0]][1].startswith("- "):
            ind, l = lines[pos[0]]
            k, _, v = l.partition(":")
            k = k.strip().strip("'\"")
            pos[0] += 1
            if v.strip():
                res[k] = _scalar(v)
            elif pos[0] < len(lines) and (lines[pos[0]][0] > ind or (lines[pos[0]][0] == ind and lines[pos[0]][1].startswith("- "))):
                res[k] = block(lines[pos[0]][0])
            else:
                res[k] = None
        return res

    return block(lines[0][0]) if lines else {}
