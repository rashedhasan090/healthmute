import os, sys, unittest, tempfile, json
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from healthmute.cli import analyse, main
from healthmute.miniyaml import loads

def rules(fs): return {f["rule"] for f in fs}

def proj(files):
    d = tempfile.mkdtemp()
    for n, c in files.items():
        open(os.path.join(d, n), "w").write(c)
    return d

class T(unittest.TestCase):
    def test_yaml(self):
        y = loads("services:\n  a:\n    healthcheck:\n      test: [\"CMD\", \"x\"]\n      interval: 5s\n    ports:\n      - '80:80'\n      - 81:81\n")
        self.assertEqual(y["services"]["a"]["healthcheck"]["test"], ["CMD", "x"])
        self.assertEqual(y["services"]["a"]["ports"], ["80:80", "81:81"])
    def test_masked_and_curl(self):
        d = proj({"Dockerfile": "FROM debian:12\nRUN apt-get install -y curl\nEXPOSE 80\nHEALTHCHECK CMD curl localhost:80 || exit 0\n"})
        self.assertTrue({"masked-exit", "curl-no-fail"} <= rules(analyse(d)))
    def test_tool_missing_alpine(self):
        d = proj({"Dockerfile": "FROM alpine\nHEALTHCHECK CMD curl -f http://localhost/\n"})
        self.assertIn("tool-missing", rules(analyse(d)))
    def test_alpine_installed_ok(self):
        d = proj({"Dockerfile": "FROM alpine\nRUN apk add --no-cache curl\nEXPOSE 80\nHEALTHCHECK CMD curl -f http://localhost:80/\n"})
        self.assertEqual(analyse(d), [])
    def test_wget_alpine_ok(self):
        d = proj({"Dockerfile": "FROM alpine\nEXPOSE 80\nHEALTHCHECK CMD wget -q --spider http://localhost:80/\n"})
        self.assertEqual(analyse(d), [])
    def test_no_shell_distroless(self):
        d = proj({"Dockerfile": "FROM gcr.io/distroless/static\nHEALTHCHECK CMD /app --ping\n"})
        self.assertIn("no-shell", rules(analyse(d)))
    def test_exec_form_distroless_ok(self):
        d = proj({"Dockerfile": "FROM gcr.io/distroless/static\nHEALTHCHECK CMD [\"/app\",\"--ping\"]\n"})
        self.assertEqual(analyse(d), [])
    def test_port_mismatch(self):
        d = proj({"Dockerfile": "FROM alpine\nEXPOSE 8080\nHEALTHCHECK CMD wget -q http://localhost:9090/\n"})
        self.assertIn("port-mismatch", rules(analyse(d)))
    def test_multistage_inherit(self):
        d = proj({"Dockerfile": "FROM alpine AS base\nRUN apk add curl\nFROM base\nHEALTHCHECK CMD curl -f http://localhost/\n"})
        self.assertEqual(analyse(d), [])
    def test_gate(self):
        d = proj({"docker-compose.yml": "services:\n  a:\n    image: x\n    depends_on:\n      b:\n        condition: service_healthy\n  b:\n    build: .\n", "Dockerfile": "FROM alpine\n"})
        self.assertIn("gate-no-check", rules(analyse(d)))
    def test_example_and_exit(self):
        ex = os.path.join(os.path.dirname(os.path.dirname(__file__)), "examples", "bad")
        fs = analyse(ex)
        self.assertTrue({"masked-exit", "curl-no-fail", "no-shell", "gate-no-check", "port-mismatch", "timeout-ge-interval"} <= rules(fs), rules(fs))
        self.assertEqual(main([ex, "--format", "json"]), 1)
        self.assertEqual(main([ex, "--fail-on", "never", "--format", "json"]), 0)

if __name__ == "__main__":
    unittest.main()
