"""Rules that decide whether a healthcheck command can tell healthy from broken."""
import re, shlex
from .dockerfile import minimal_base

# which tools ship in which base family (conservative)
HAS = {
    "scratch": set(),
    "gcr.io/distroless": set(),
    "cgr.dev/chainguard": set(),
    "busybox": {"wget", "nc", "sh", "test", "cat"},
    "alpine": {"wget", "nc", "sh", "test", "cat"},   # busybox applets; no curl
    "slim": {"sh", "test", "cat", "bash"},           # no curl/wget by default
}
PROBE_TOOLS = {"curl", "wget", "nc", "ncat", "pg_isready", "redis-cli", "mysqladmin", "grpc_health_probe", "http-get", "python", "python3", "node", "wget"}
SHELLS = {"sh", "bash", "/bin/sh", "/bin/bash", "ash", "/bin/ash"}

def _dur(s):
    if s is None:
        return None
    m = re.fullmatch(r"(\d+(?:\.\d+)?)(ms|s|m|h)?", str(s).strip())
    if not m:
        return None
    return float(m.group(1)) * {"ms": .001, None: 1, "s": 1, "m": 60, "h": 3600}[m.group(2)]

def check(hc, base_root, installs, expose, where, svc="", ):
    """hc: {'argv': [...], 'shell': bool, 'opts': {...}}  returns list of findings"""
    out = []
    argv = hc["argv"]
    shell = hc["shell"]
    if argv and argv[0] == "NONE":
        return out
    # normalise compose style
    cmdstr = " ".join(argv[2:]) if shell and len(argv) >= 3 else " ".join(argv)
    fam = minimal_base(base_root or "")
    avail = HAS.get(fam)
    def add(rule, sev, msg):
        out.append({"rule": rule, "severity": sev, "where": where, "service": svc, "message": msg})
    # masked exit code
    if re.search(r"(\|\||;)\s*(true|exit\s+0|:)\s*$", cmdstr.strip()) or re.search(r"\|\|\s*(true|exit\s+0)\b", cmdstr):
        add("masked-exit", "error", "healthcheck swallows its own failure (|| true / exit 0): container is always reported healthy")
    if re.search(r"^(true|exit\s+0|:)$", cmdstr.strip()):
        add("masked-exit", "error", "healthcheck command is a constant success")
    # a pipeline hides the left-hand exit status
    if shell and re.search(r"\bcurl\b[^|]*\|\s*(grep|head|tail|cat|tee|jq)\b", cmdstr) and "pipefail" not in cmdstr:
        add("pipe-mask", "warn", "pipeline status comes from the last command: curl failure is hidden unless the right side fails too (no pipefail)")
    # shell form needs a shell
    if shell and fam in ("scratch", "gcr.io/distroless", "cgr.dev/chainguard") and "debug" not in (base_root or ""):
        add("no-shell", "error", "shell-form/CMD-SHELL healthcheck but base %s has no /bin/sh: check will always fail" % base_root)
    # tools
    toks = []
    try:
        toks = shlex.split(cmdstr)
    except ValueError:
        toks = cmdstr.split()
    cmds = []
    segs = re.split(r"&&|\|\||;|\|", cmdstr)
    for sg in segs:
        try:
            w = shlex.split(sg)
        except ValueError:
            w = sg.split()
        while w and (w[0] in ("exec", "!") or "=" in w[0] and not w[0].startswith("-")):
            w = w[1:]
        if w:
            cmds.append(w)
    if not shell and argv:
        cmds = [argv]
    for w in cmds:
        tool = w[0].split("/")[-1]
        if tool in ("curl", "wget", "nc", "pg_isready", "redis-cli", "mysqladmin", "grpc_health_probe", "ncat") and avail is not None:
            if tool not in avail and tool not in installs and not (tool == "pg_isready" and "postgresql-client" in installs):
                add("tool-missing", "error", "healthcheck uses %s but base %s does not ship it and the Dockerfile never installs it" % (tool, base_root))
        if tool == "curl":
            flags = " ".join(w[1:])
            if not re.search(r"(^|\s)-[a-zA-Z]*f|--fail\b", flags):
                add("curl-no-fail", "error", "curl without -f exits 0 on HTTP 4xx/5xx: a crashing app that still answers counts as healthy")
        if tool in ("python", "python3") and "urlopen" in cmdstr and "status" not in cmdstr and "raise_for" not in cmdstr:
            pass
        # port mismatch
        for a in w[1:]:
            m = re.search(r"(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]):(\d+)", a)
            if m and expose and int(m.group(1)) not in expose:
                add("port-mismatch", "warn", "probes port %s but the image only EXPOSEs %s" % (m.group(1), ",".join(map(str, sorted(expose)))))
    if tool_is_shell_only(argv, shell) is False:
        pass
    # timing
    iv, to = _dur(hc["opts"].get("interval")), _dur(hc["opts"].get("timeout"))
    if iv is not None and to is not None and to >= iv:
        add("timeout-ge-interval", "warn", "timeout (%ss) >= interval (%ss): checks pile up" % (to, iv))
    r = _dur(hc["opts"].get("retries"))
    if hc["opts"].get("retries") is not None:
        try:
            if int(hc["opts"]["retries"]) <= 1:
                add("single-retry", "info", "retries=%s: one slow probe flips the container to unhealthy" % hc["opts"]["retries"])
        except ValueError:
            pass
    return out

def tool_is_shell_only(argv, shell):
    return False
