"""Check the built-in Dr.COM profile over the wire using only disposable credentials."""
import json
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


class Portal(BaseHTTPRequestHandler):
    online = False
    release = True
    require_cookie = False
    logins = []

    def do_GET(self):
        path = urlsplit(self.path)
        if path.path == "/check" and not Portal.online:
            self.send_response(302)
            self.send_header("Location", "/page?wlanacip=192.0.2.9&wlanacname=unused")
            self.end_headers()
            return
        if path.path == "/check":
            self.send_response(204)
            self.end_headers()
            return
        self.send_response(200)
        body = b""
        if path.path in ("/page", "/"):
            if Portal.require_cookie:
                self.send_header("Set-Cookie", "SID=example; Path=/eportal; HttpOnly")
                self.send_header("Set-Cookie", "private_path=hidden; Path=/other")
                self.send_header("Set-Cookie", "secure_sid=hidden; Secure; Path=/")
        elif path.path == "/eportal/portal/login":
            headers = self.headers
            required_cookie = "SID=example" if Portal.require_cookie else None
            accepted = (
                self.path == self.server.expected_path
                and headers.get("Referer") == self.server.page_origin + "/"
                and headers.get("User-Agent") == self.server.profile["jsonp_user_agent"]
                and "Edg/147." in headers.get("User-Agent", "")
                and headers.get("Accept-Language") == self.server.profile["jsonp_accept_language"]
                and headers.get("Host") == self.server.host_header
                and headers.get("Accept") == "*/*"
                and headers.get("Cookie") == required_cookie
            )
            Portal.logins.append(accepted)
            Portal.online = accepted and Portal.release
            reply = {"result": 1} if accepted else {"result": 0, "ret_code": 1, "msg": "认证出现异常！"}
            body = ("dr1003(" + json.dumps(reply) + ");").encode()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


exe = Path(sys.argv[1] if len(sys.argv) > 1 else "target/debug/campus-auth-router").resolve()
with tempfile.TemporaryDirectory() as tmp:

    def cli(*args, code=0):
        proc = subprocess.run([exe, *args, "--json"], text=True, input="{}", capture_output=True, timeout=30)
        assert proc.returncode == code, (proc.returncode, proc.stdout, proc.stderr)
        assert "fixture%40" not in proc.stderr and "SID=example" not in proc.stderr
        return json.loads(proc.stdout), proc.stderr

    templates, _ = cli("template_list")
    template = next(t for t in templates["templates"] if t["id"] == "builtin-drcom-dr1003")
    assert template["name"] == "温州科技职业学院 · 有线校园网"
    options = template["options"]
    ip = "192.0.2.8"
    host = "127.0.0.1"
    with ThreadingHTTPServer((host, 0), Portal) as page, ThreadingHTTPServer((host, 0), Portal) as login:
        origin = f"http://{host}:{login.server_port}"
        login.page_origin = f"http://{host}:{page.server_port}"
        login.host_header = f"{host}:{login.server_port}"
        login.profile = options
        login.expected_path = ("/eportal/portal/login?callback=dr1003&login_method=1&user_account=%2C0%2Cstudent"
            f"&user_password=fixture%40&wlan_user_ip={ip}&wlan_user_ipv6=&wlan_user_mac=000000000000"
            "&wlan_ac_ip=&wlan_ac_name=&authex_enable=2&business_type=0&jsVersion=4.2.1"
            "&terminal_type=1&lang=zh-cn&v=4122&lang=zh")
        for srv in (page, login):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        cfg = Path(tmp, "fixture.uci")
        fields = dict(options, protocol=template["protocol"], operator="telecom", enabled="0",
                      auth_url=origin+urlsplit(template["auth_url"]).path, check_url=origin+"/check",
                      login_page_url=login.page_origin+"/page?private=context", fixed_ip=ip,
                      student_id="student", password="fixture@")
        def configure():
            cfg.write_text("config main 'main'\n" + "".join(f" option {k} '{v}'\n" for k, v in fields.items()))
        configure()
        for need_cookie in (False, True):
            Portal.online, Portal.require_cookie = False, need_cookie
            assert cli("auth", "-c", str(cfg))[0]["kind"] == "success"
        Portal.online, Portal.release = False, False
        unreleased, _ = cli("auth", "-c", str(cfg), code=2)
        assert unreleased["kind"] == "network_error" and "仍被认证门户拦截" in unreleased["msg"]
        assert Portal.logins == [True, True, True]
        fields["jsonp_extra"] = "authex_enable=2"
        configure()
        result, log = cli("auth", "-c", str(cfg), code=1)
        assert result["kind"] == "failed" and "认证出现异常" in result["msg"]
        assert "ret_code=1" in log and Portal.logins[3:] and not any(Portal.logins[3:])
        login.shutdown()
        page.shutdown()
print("PASS dr1003 profile, exact query, headers, cookie scope, HTTP 200 rejection and release check")
