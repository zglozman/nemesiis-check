"""Offline tests: run the checker against local mock servers (no network)."""
import contextlib
import io
import os
import re
import socket
import subprocess
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import nemesiis_check as nc  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


class MockServer:
    """mode: 'vulnerable' (executes on the 4.0.15744.161 gadget), 'patched' (404), 'waf' (403)."""

    def __init__(self, mode):
        self.mode, self.requests = mode, []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.url = f"http://127.0.0.1:{self.sock.getsockname()[1]}"
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            with c:
                data = b""
                while b"\r\n\r\n" not in data:
                    data += c.recv(8192)
                path = data.split(b"\r\n")[0].decode().split(" ")[1]
                self.requests.append(path)
                if self.mode == "waf":
                    c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                elif self.mode == "vulnerable" and "4.0.15744.161" in path:
                    tok = re.search(r"%E2%80%9C([a-z]{12})%E2%80%9D", path).group(1)
                    c.sendall(f"HTTP/1.1 200 OK\r\nX-ZeevEgg: {tok}\r\nContent-Length: 0\r\n\r\n".encode())
                else:
                    c.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")

    def close(self):
        self.sock.close()


def run(argv):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        rc = nc.main(argv)
    return rc, out.getvalue()


class CheckerTests(unittest.TestCase):
    def test_vulnerable(self):
        s = MockServer("vulnerable")
        rc, out = run([s.url])
        self.assertEqual(rc, 1)
        self.assertIn("VERDICT VULNERABLE", out)
        self.assertEqual(len(s.requests), 1, "stops at the first hit")
        s.close()

    def test_patched_is_not_confirmed(self):
        s = MockServer("patched")
        rc, out = run([s.url])
        self.assertEqual(rc, 0)
        self.assertIn("VERDICT NOT_CONFIRMED", out)
        self.assertEqual(len(s.requests), len(nc.GADGETS))
        s.close()

    def test_waf_block(self):
        s = MockServer("waf")
        rc, out = run([s.url, "--expect-block"])
        self.assertEqual(rc, 0)
        self.assertIn("VERDICT BLOCKED_BY_WAF", out)
        self.assertEqual(len(s.requests), 1)
        s.close()

    def test_expect_block_fails_when_not_blocked(self):
        s = MockServer("patched")
        rc, out = run([s.url, "--expect-block"])
        self.assertEqual(rc, 1)
        self.assertEqual(len(s.requests), 1)
        s.close()

    def test_request_shape(self):
        p = nc.build_path("abcdefghijkl", nc.GADGETS[0])
        self.assertTrue(p.startswith("/(X(A))/:%E2%80%9D,1)%E2%80%A8"))
        self.assertIn("r.Headers(%E2%80%9CX-ZeevEgg%E2%80%9D)=%E2%80%9Cabcdefghijkl%E2%80%9D", p)
        self.assertTrue(p.endswith("?x"))
        p.encode("ascii")  # everything on the wire is percent-encoded ASCII

    @unittest.skipUnless(subprocess.run(["which", "pwsh"], capture_output=True).returncode == 0, "pwsh not installed")
    def test_powershell_template_matches_python(self):
        script = (
            "$e=$null;$t=$null;"
            "$ast=[System.Management.Automation.Language.Parser]::ParseFile($env:NEMESIIS_PS1,[ref]$t,[ref]$e);"
            "if($e.Count){throw 'parse errors'};"
            "$a=$ast.FindAll({$args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and $args[0].Left.Extent.Text -eq '$tpl'},$true)[0];"
            "[Console]::Out.Write((Invoke-Expression $a.Right.Extent.Text))"
        )
        env = dict(os.environ, NEMESIIS_PS1=os.path.abspath(os.path.join(ROOT, "Check-NemesIIS.ps1")))
        ps = subprocess.run(["pwsh", "-NoProfile", "-Command", script], env=env,
                            capture_output=True, text=True, check=True).stdout
        self.assertEqual(ps, nc.TPL.replace("{token}", "{TOKEN}").replace("{gadget}", "{DIR}/{FILE}"))


if __name__ == "__main__":
    unittest.main()
