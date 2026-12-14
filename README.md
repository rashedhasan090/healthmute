# healthmute

An offline, stdlib-only Python CLI that finds Docker `HEALTHCHECK`s (Dockerfile and Compose) that **cannot tell healthy from broken**, so the container shows "healthy" while the app is down, or "unhealthy" forever for the wrong reason.

## What's novel

Healthcheck linters usually only check that one exists. healthmute reasons about whether the check *can work* by joining three facts that live in different places:

- the final stage's base image (resolved through multi-stage `FROM x AS y` chains) and what the Dockerfile `RUN`s install,
- the probe command (parsed per pipeline segment, exec vs shell form, Compose `CMD` / `CMD-SHELL` / string),
- the `EXPOSE`d ports and Compose `depends_on: condition: service_healthy` graph.

Rules: `masked-exit` (`|| true`, `exit 0`), `curl-no-fail` (curl without `-f` returns 0 on a 500), `pipe-mask` (curl piped into grep without pipefail), `tool-missing` (curl on alpine/slim/distroless without installing it), `no-shell` (shell form on scratch/distroless), `port-mismatch`, `timeout-ge-interval`, `single-retry`, `gate-no-check` (a service waits on a dependency that has no healthcheck), `no-healthcheck`.

## Install and run

```
git clone https://github.com/rashedhasan090/healthmute && cd healthmute
python3 -m healthmute path/to/project            # dir with Dockerfile / compose.yml, or a single file
python3 -m healthmute . --format json --fail-on warn
```

Exit code is 1 when a finding meets `--fail-on` (default `error`), so it works as a CI gate. No dependencies; includes a small YAML-subset parser for Compose files.

## Demo

```
$ python3 -m healthmute examples/bad
ERROR curl-no-fail  ...:web: curl without -f exits 0 on HTTP 4xx/5xx ...
ERROR masked-exit   ...:api (Dockerfile HEALTHCHECK): healthcheck swallows its own failure ...
ERROR no-shell      ...:web: shell-form/CMD-SHELL healthcheck but base gcr.io/distroless/static has no /bin/sh
ERROR gate-no-check ...:api: depends_on worker: service_healthy but worker defines no healthcheck
WARN  port-mismatch ...:api: probes port 9090 but the image only EXPOSEs 8080
```

## Tests

`python3 -m unittest discover -s tests`

## Limits

Base-image tool inventories are conservative heuristics (alpine ships busybox wget/nc, not curl). Images pulled by name only are not inspected beyond their name. MIT licensed.
