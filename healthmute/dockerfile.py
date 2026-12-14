"""Parse the parts of a Dockerfile that decide whether a HEALTHCHECK can work."""
import json, re

def logical_lines(text):
    buf, out = "", []
    for raw in text.splitlines():
        s = raw.rstrip()
        if not buf and (not s.strip() or s.lstrip().startswith("#")):
            continue
        if s.endswith("\\"):
            buf += s[:-1] + " "
            continue
        out.append(buf + s)
        buf = ""
    if buf:
        out.append(buf)
    return out

MINIMAL = ("scratch", "gcr.io/distroless", "cgr.dev/chainguard", "busybox")

def parse(text):
    info = {"stages": [], "healthcheck": None, "expose": set(), "installs": set(), "base": None, "none": False}
    cur = None
    for l in logical_lines(text):
        m = re.match(r"(\w+)\s*(.*)", l.strip(), re.S)
        if not m:
            continue
        ins, rest = m.group(1).upper(), m.group(2)
        if ins == "FROM":
            parts = rest.split()
            parts = [p for p in parts if not p.startswith("--")]
            cur = {"image": parts[0], "name": parts[2] if len(parts) > 2 and parts[1].lower() == "as" else None,
                   "healthcheck": None, "expose": set(), "installs": set(), "none": False}
            info["stages"].append(cur)
        elif cur is None:
            continue
        elif ins == "EXPOSE":
            for p in rest.split():
                mm = re.match(r"(\d+)", p)
                if mm:
                    cur["expose"].add(int(mm.group(1)))
        elif ins == "HEALTHCHECK":
            if rest.strip().upper().startswith("NONE"):
                cur["none"] = True
                cur["healthcheck"] = None
            else:
                opts = dict(re.findall(r"--([\w-]+)=(\S+)", rest))
                cmd = re.sub(r"--[\w-]+=\S+\s*", "", rest).strip()
                cmd = re.sub(r"^CMD\s*", "", cmd, flags=re.I)
                if cmd.startswith("["):
                    try:
                        argv = json.loads(cmd)
                        cur["healthcheck"] = {"argv": argv, "shell": False, "opts": opts}
                    except ValueError:
                        cur["healthcheck"] = {"argv": ["/bin/sh", "-c", cmd], "shell": True, "opts": opts}
                else:
                    cur["healthcheck"] = {"argv": ["/bin/sh", "-c", cmd], "shell": True, "opts": opts}
                cur["none"] = False
        elif ins == "RUN":
            for t in re.findall(r"(?:apk add|apt-get install|apt install|yum install|dnf install|microdnf install)([^&;|]*)", rest):
                cur["installs"].update(w for w in t.split() if not w.startswith("-"))
            for t in re.findall(r"(?:^|[\s;&|])(curl|wget)\s+-", rest):
                pass
        elif ins == "COPY" and "--from" not in rest:
            pass
    final = info["stages"][-1] if info["stages"] else None
    if final:
        # inheritance from an earlier named stage
        for st in info["stages"]:
            pass
        base = final["image"]
        chain = []
        stages = {s["name"]: s for s in info["stages"] if s["name"]}
        seen = set()
        s = final
        while s["image"] in stages and s["image"] not in seen:
            seen.add(s["image"])
            parent = stages[s["image"]]
            chain.append(parent)
            s = parent
        root = s["image"]
        merged = {"image": final["image"], "root": root, "healthcheck": final["healthcheck"],
                  "expose": set(final["expose"]), "installs": set(final["installs"]), "none": final["none"]}
        for p in chain:
            merged["expose"] |= p["expose"]
            merged["installs"] |= p["installs"]
            if merged["healthcheck"] is None and not merged["none"] and p["healthcheck"]:
                merged["healthcheck"] = p["healthcheck"]
        return merged
    return None

def minimal_base(root):
    r = root.lower()
    if r == "scratch":
        return "scratch"
    for m in MINIMAL:
        if r.startswith(m):
            return m
    if "alpine" in r:
        return "alpine"
    if "slim" in r or "debian" in r or "ubuntu" in r:
        return "slim"
    return None
