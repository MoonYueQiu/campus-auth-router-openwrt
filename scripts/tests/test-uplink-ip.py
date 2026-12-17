"""Exercise the CLI using netifd snapshots and a local connectivity probe."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading


class Probe(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append(self.path)
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_):
        pass


binary = Path(__file__).resolve().parents[2] / 'target/debug/campus-auth-router'
with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(('127.0.0.1', 0), Probe) as server:
    server.requests = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    ubus = Path(tmp, 'ubus')
    ubus.write_text("""#!/bin/sh
[ "$4" = network.interface ] && [ "$5" = dump ] || exit 1
printf '%s' "$NETIFD_FIXTURE"
""")
    ubus.chmod(0o700)
    env = dict(os.environ, PATH=tmp + os.pathsep + os.environ['PATH'])
    root = f'http://127.0.0.1:{server.server_port}'
    lan = {'interface': 'lan', 'up': True, 'ipv4-address': [{'address': '192.168.1.1'}]}
    wan = {'interface': 'wan', 'up': False}
    wwan = {'interface': 'wwan', 'up': True, 'ipv4-address': []}
    interfaces = [lan, wan, wwan]

    def cli(command, interface='auto', check_url=root + '/generate_204', code=1):
        env['NETIFD_FIXTURE'] = json.dumps({'interface': interfaces})
        config = f"""config campus-auth-router 'main'
 option auth_url '{root}/login'
 option check_url '{check_url}'
 option student_id 'fixture'
 option password 'fixture'
 option fixed_ip '192.0.2.7'
 option wan_iface '{interface}'
"""
        result = subprocess.run([binary, command, '--json', '-c', '/dev/stdin'], input=config,
                                text=True, capture_output=True, env=env, timeout=12)
        assert result.returncode == code, (command, result.stdout, result.stderr)
        return json.loads(result.stdout)

    assert cli('check')['kind'] == 'no_ipv4'
    assert 'wwan' in cli('check', 'wwan')['reason']
    assert '未找到上联接口' in cli('check', 'missing')['reason']
    assert 'IPv4' in cli('discover', code=2)['error']
    assert 'IPv4' in cli('auth', code=2)['msg']
    report = cli('detect-ip', code=0)
    assert 'DHCP' in report['uplink_error']
    assert report['fallback_ip'] is None and report['kernel_source_ip'] is None
    wwan['ipv4-address'] = [{'address': '169.254.8.9'}]
    assert cli('check')['kind'] == 'no_ipv4'
    assert not server.requests

    wwan['ipv4-address'] = [{'address': '100.64.3.2'}]
    assert cli('check', 'wan')['kind'] == 'no_ipv4'
    assert cli('check', code=0)['kind'] == 'connected'
    assert cli('check', 'wwan', 'http://no-name.invalid./check')['kind'] == 'dns_pending'
    wwan['interface'] = 'campus'
    wwan['route'] = [{'target': '0.0.0.0', 'mask': 0}]
    assert cli('check', code=0)['kind'] == 'connected'
    assert cli('check', 'campus', code=0)['kind'] == 'connected'
    interfaces.clear()
    assert cli('check', code=0)['kind'] == 'connected'
    assert server.requests == ['/generate_204'] * 4
    server.shutdown()
print('PASS missing IPv4, multiple uplinks, address recovery, DNS errors and unknown topology')
