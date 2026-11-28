"""Exercise the installed CLI with synthetic CUIT exchanges, locally or over SSH."""
import argparse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import subprocess
import threading
from urllib.parse import parse_qs, urlsplit

SESSION = "fixture-session"
KEY = "Qvy2L55c2aTCHUc6uX/Llw=="
PASSWORD = "zzprobe0001"
EXECUTION = "fixture-execution"


class Portal(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, code, body="", **headers):
        data = body.encode()
        self.send_response(code)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, location, **headers):
        self.reply(302, Location=location, **headers)

    def do_GET(self):
        st = self.server
        path = urlsplit(self.path).path
        if path == "/check":
            assert not self.headers.get("Cookie")
            if st.checked and st.scenario == "delayed" and st.checks == 0:
                st.checks += 1
                return self.redirect("/entry")
            if st.scenario == "online" or st.checked and st.scenario != "unreleased":
                return self.reply(204)
            return self.redirect("/entry")
        if path == "/entry":
            if st.scenario == "loop":
                return self.redirect("/entry")
            if st.scenario == "external":
                return self.redirect("http://127.0.0.1:1/untrusted")
            return self.redirect("/portal/portal-main?sessionId=" + SESSION +
                                 "&userIp=192.0.2.7&userMac=001122334455&nasIp=192.0.2.1&flowKey=flow&customPageId=pc",
                                 **{"Set-Cookie": "SID=fixture-cookie; Path=/"})
        assert self.headers["Cookie"] == "SID=fixture-cookie"
        if path == "/portal/portal-main":
            return self.reply(200, "portal")
        assert path == "/cas-sso/login"
        q = parse_qs(urlsplit(self.path).query)
        assert q["flowSessionId"] == [SESSION] and q["nasIp"] == ["192.0.2.1"]
        extra = '<input required name="otp">' if st.scenario == "interaction" else ""
        self.reply(200, f'<p id="login-croypto">{KEY}</p><p id="login-page-flowkey">{EXECUTION}</p>{extra}')

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        st = self.server
        assert self.headers["Cookie"] == "SID=fixture-cookie" and self.headers["isPortal"] == "true"
        path = urlsplit(self.path).path
        if path == "/cas-sso/login":
            st.submissions += 1
            assert self.headers["Content-Type"] == "application/x-www-form-urlencoded"
            form = parse_qs(body.decode())
            assert form["username"] == ["fixture-user"] and form["execution"] == [EXECUTION]
            assert form["password"] == ["Uz/UJgU3BdOiWO9Bfrykrg=="]
            assert form["captcha_payload"] == ["Ii6DBPcKY/RNKmCO1LcKXQ=="]
            if st.scenario == "rejected":
                return self.reply(401)
            if st.scenario == "expired":
                return self.reply(410)
            if st.scenario == "external_ticket":
                return self.redirect("http://127.0.0.1:1/ok?ticket=ST-fixture")
            if st.scenario == "false_success":
                return self.redirect("/home")
            return self.redirect("/portal/ok?ticket=ST-fixture")
        assert self.headers.get_all("Content-Type") == ["application/json"]
        payload = json.loads(body)
        assert payload["sessionId"] == SESSION
        if path == "/eportal/workFlow/getCurrentNode":
            assert payload["flowKey"] == "flow"
            return self.reply(200, '{"code":200}')
        if path == "/eportal/network/serviceSelection":
            items = [{"key": "联通", "value": "unicom"}]
            if st.scenario in ("multiple", "selected"):
                items.append({"key": "电信", "value": "telecom"})
            if st.scenario == "zero":
                items = []
            st.checked = not items
            return self.reply(200, json.dumps({"code": 200, "data": items}))
        assert path == "/eportal/network/serviceLogin"
        assert payload["service"] == ("telecom" if st.scenario == "selected" else "unicom")
        st.checked = True
        self.reply(200, '{"code":200}')


@contextmanager
def endpoint(server, ssh):
    port = server.server_port
    if not ssh:
        yield port
        return
    prefix = ["ssh", "-S", ssh[0], "-o", "BatchMode=yes"]
    spec = f"0:127.0.0.1:{port}"
    def control(operation):
        return subprocess.check_output(prefix + ["-O", operation, "-R", spec, ssh[1]], text=True)
    assigned = int(control("forward").strip())
    try:
        yield assigned
    finally:
        control("cancel")


def run(binary, ssh):
    with ThreadingHTTPServer(("127.0.0.1", 0), Portal) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        with endpoint(server, ssh) as port:
            for scenario, kind, submits, reason in [
                ("success", "success", 1, ""), ("delayed", "success", 1, ""), ("online", "already_online", 0, ""),
                ("rejected", "failed", 1, "拒绝"), ("expired", "failed", 1, "失效"),
                ("false_success", "failed", 1, "票据"), ("unreleased", "failed", 1, "放行"),
                ("multiple", "failed", 1, "认证服务"), ("selected", "success", 1, ""),
                ("zero", "success", 1, ""), ("interaction", "failed", 0, "额外交互"),
                ("loop", "failed", 0, "循环"), ("external", "failed", 0, "源站"),
                ("external_ticket", "failed", 1, "源站"),
            ]:
                server.checks = 0
                server.scenario, server.submissions, server.checked = scenario, 0, False
                base = f"http://127.0.0.1:{port}"
                options = dict(protocol="ruijie_eportal", ruijie_variant="cuit_cas", auth_url=base,
                               check_url=base + "/check", student_id="fixture-user", password=PASSWORD,
                               ruijie_service="telecom" if scenario == "selected" else "")
                config = "config x 'main'\n" + "".join(f"option {k} '{v}'\n" for k, v in options.items())
                cmd = [binary, "auth", "--json", "--config", "/dev/stdin"]
                if ssh:
                    cmd = ["ssh", "-S", ssh[0], "-o", "BatchMode=yes", ssh[1]] + cmd
                result = subprocess.run(cmd, input=config, text=True, capture_output=True, timeout=45)
                reply = json.loads(result.stdout)
                assert reply["kind"] == kind and reason in reply["msg"], (scenario, reply)
                assert (result.returncode == 0) == (kind in ("success", "already_online")), scenario
                assert server.submissions == submits, scenario
                assert not any(s in result.stdout + result.stderr for s in
                               (KEY, PASSWORD, SESSION, EXECUTION, "fixture-user", "ST-fixture", "fixture-cookie"))
                print(f"{scenario}: {kind}", flush=True)
        server.shutdown()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default="target/debug/campus-auth-router")
    parser.add_argument("--ssh", nargs=2, metavar=("CONTROL_SOCKET", "DESTINATION"))
    args = parser.parse_args()
    run(args.binary, args.ssh)
