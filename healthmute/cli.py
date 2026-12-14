import argparse, json, os, sys
from . import __version__
from .dockerfile import parse as parse_df
from .miniyaml import loads
from .rules import check

SEV = {"info": 0, "warn": 1, "error": 2}
COMPOSE_NAMES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")

def _hc_from_compose(h):
    t = h.get("test")
    if t is None:
        return None
    if isinstance(t, str):
        argv = ["/bin/sh", "-c", t]; sh = True
    elif t and t[0] == "NONE":
        return {"argv": ["NONE"], "shell": False, "opts": {}}
    elif t and t[0] == "CMD-SHELL":
        argv = ["/bin/sh", "-c", " ".join(t[1:])]; sh = True
    elif t and t[0] == "CMD":
        argv = t[1:]; sh = False
    else:
        argv = t; sh = False
    opts = {k: h.get(k) for k in ("interval", "timeout", "retries", "start_period") if h.get(k) is not None}
    return {"argv": argv, "shell": sh, "opts": opts}

def analyse(root):
    findings = []
    dockerfiles = {}
    def load_df(path):
        if path not in dockerfiles:
            try:
                dockerfiles[path] = parse_df(open(path).read())
            except OSError:
                dockerfiles[path] = None
        return dockerfiles[path]
    composes = [os.path.join(root, n) for n in COMPOSE_NAMES if os.path.exists(os.path.join(root, n))]
    df_path = os.path.join(root, "Dockerfile")
    if os.path.isfile(root):
        if os.path.basename(root).startswith(("docker-compose", "compose")):
            composes, df_path, root = [root], None, os.path.dirname(root) or "."
        else:
            df_path, composes, root = root, [], os.path.dirname(root) or "."
    covered = set()
    for cp in composes:
        data = loads(open(cp).read()) or {}
        svcs = data.get("services") or {}
        for name, s in svcs.items():
            s = s or {}
            build = s.get("build")
            dfp = None
            if build:
                ctx = build if isinstance(build, str) else build.get("context", ".")
                dfn = "Dockerfile" if isinstance(build, str) else build.get("dockerfile", "Dockerfile")
                dfp = os.path.join(root, ctx, dfn)
            info = load_df(dfp) if dfp else None
            if dfp:
                covered.add(os.path.abspath(dfp))
            hcd = s.get("healthcheck")
            where = "%s:%s" % (os.path.relpath(cp), name)
            image = s.get("image") if not build else None
            base_root = info["root"] if info else (image or "")
            installs = info["installs"] if info else set()
            expose = info["expose"] if info else set()
            if isinstance(hcd, dict) and hcd.get("disable") in (True, "true"):
                hcd = {"test": ["NONE"]}
            hc = _hc_from_compose(hcd) if isinstance(hcd, dict) else None
            if hc is None and info and info["healthcheck"]:
                hc = info["healthcheck"]; where += " (Dockerfile HEALTHCHECK)"
            if hc:
                for f in check(hc, base_root if (build or image) else "", installs if build else set(), expose, where, name):
                    findings.append(f)
            # dependents
            dep = s.get("depends_on")
            if isinstance(dep, dict):
                for tgt, cond in dep.items():
                    if isinstance(cond, dict) and cond.get("condition") == "service_healthy":
                        t = svcs.get(tgt) or {}
                        th = t.get("healthcheck")
                        tb = t.get("build")
                        tinfo = None
                        if tb:
                            c = tb if isinstance(tb, str) else tb.get("context", ".")
                            n = "Dockerfile" if isinstance(tb, str) else tb.get("dockerfile", "Dockerfile")
                            tinfo = load_df(os.path.join(root, c, n))
                        has = (isinstance(th, dict) and th.get("test") and th.get("test") != ["NONE"] and not th.get("disable")) or (tinfo and tinfo["healthcheck"])
                        if not has and (tb or isinstance(th, dict) or t.get("image") is None):
                            findings.append({"rule": "gate-no-check", "severity": "error", "where": where, "service": name,
                                "message": "depends_on %s: service_healthy but %s defines no healthcheck: startup will hang or fail" % (tgt, tgt)})
    if df_path and os.path.isfile(df_path) and os.path.abspath(df_path) not in covered:
        info = load_df(df_path)
        if info:
            if info["healthcheck"]:
                findings += check(info["healthcheck"], info["root"], info["installs"], info["expose"], os.path.relpath(df_path))
            elif not info["none"] and info["expose"]:
                findings.append({"rule": "no-healthcheck", "severity": "info", "where": os.path.relpath(df_path), "service": "",
                                 "message": "EXPOSEs %s but defines no HEALTHCHECK" % ",".join(map(str, sorted(info["expose"])))})
    return findings

def main(argv=None):
    ap = argparse.ArgumentParser(prog="healthmute", description="Find Docker healthchecks that cannot tell healthy from broken.")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--format", choices=("text", "json"), default="text")
    ap.add_argument("--fail-on", choices=("info", "warn", "error", "never"), default="error")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)
    fs = analyse(a.path)
    fs.sort(key=lambda f: (-SEV[f["severity"]], f["where"], f["rule"]))
    if a.format == "json":
        print(json.dumps(fs, indent=2))
    else:
        for f in fs:
            print("%-5s %-18s %s: %s" % (f["severity"].upper(), f["rule"], f["where"], f["message"]))
        print("%d finding(s)" % len(fs))
    if a.fail_on != "never" and any(SEV[f["severity"]] >= SEV[a.fail_on] for f in fs):
        return 1
    return 0
