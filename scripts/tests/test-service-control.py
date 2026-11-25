#!/usr/bin/env python3
"""Exercise the real rpcd shell logic against temporary UCI/procd/JSON fixtures.

No router configuration or real processes are changed. Platform commands and
absolute paths are redirected; service-control logic is used without changes.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
RPC = ROOT / 'openwrt/files/usr/libexec/rpcd/campus-auth-router'


class ServiceControl(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.state = self.base / 'platform.json'
        self.snapshot = self.base / 'status.json'
        self.pid = self.base / 'pid'
        self.pid.write_text('12345')
        self.snapshot.write_text(json.dumps({'state': 'monitoring', 'enabled': True,
                                            'next_check_secs': 30, 'version': 'old'}))
        self.state.write_text(json.dumps(dict(enabled='1', boot=False, running=False,
                                              matching=True, actions=[])))
        platform = self.base / 'platform.py'
        platform.write_text('''import json, os, sys
from pathlib import Path
p = Path(os.environ['FIXTURE_STATE'])
s = json.loads(p.read_text())
a = sys.argv[1:]
if a[0] == 'uci':
    args = [v for v in a[1:] if v != '-q']
    if args[0] == 'get':
        key = args[1].rsplit('.', 1)[-1]
        print(s.get(key, ''))
    elif s.get('save_failure'):
        sys.exit(1)
    elif args[0] == 'set':
        key, value = args[1].split('=', 1)
        s[key.rsplit('.', 1)[-1]] = value
elif a[0] == 'init':
    action = a[1]
    if action == 'enabled':
        sys.exit(0 if s['boot'] else 1)
    s['actions'].append(action)
    if s.get('init_failure'):
        sys.exit(1)
    if action == 'enable': s['boot'] = True
    if action == 'disable': s['boot'] = False
    if action in ('start', 'restart'): s['running'] = s['enabled'] == '1'
    if action == 'stop': s['running'] = False
elif a[0] == 'kill':
    sys.exit(0 if s['running'] else 1)
elif a[0] == 'readlink':
    print(os.environ['FIXTURE_PROG'] if s['matching'] else '/usr/bin/other')
p.write_text(json.dumps(s))
''')
        json_tool = self.base / 'fixture-json-tool.py'
        json_tool.write_text('''import json, sys
args = sys.argv[1:]
if args[0] == 'load':
    print(json.dumps(json.loads(args[1])))
elif args[0] == 'get':
    print(json.loads(args[1]).get(args[2], ''))
else:
    value = args[4]
    if args[0] == 'boolean': value = value == '1'
    if args[0] == 'int': value = int(value)
    data = json.loads(args[1]); data[args[2]] = value
    print(json.dumps(data))
''')
        jshn = self.base / 'jshn.sh'
        jshn.write_text(f'''json_init() {{ JSON_DATA='{{}}'; }}
json_load() {{ JSON_DATA=$(python3 '{json_tool}' load "$1"); }}
json_add_string() {{ JSON_DATA=$(python3 '{json_tool}' string "$JSON_DATA" "$1" x "$2"); }}
json_add_boolean() {{ JSON_DATA=$(python3 '{json_tool}' boolean "$JSON_DATA" "$1" x "$2"); }}
json_add_int() {{ JSON_DATA=$(python3 '{json_tool}' int "$JSON_DATA" "$1" x "$2"); }}
json_get_var() {{ eval "$1=\\\"\\$(python3 '{json_tool}' get \\\"\\$JSON_DATA\\\" \\\"$2\\\")\\\""; }}
json_dump() {{ printf '%s\\n' "$JSON_DATA"; }}
uci() {{ python3 '{platform}' uci "$@"; }}
kill() {{ python3 '{platform}' kill "$@"; }}
readlink() {{ python3 '{platform}' readlink "$@"; }}
sleep() {{ :; }}
''')
        init = self.base / 'init'
        init.write_text(f'#!/bin/sh\nexec python3 "{platform}" init "$@"\n')
        init.chmod(0o755)
        prog = self.base / 'prog'
        prog.write_text('#!/bin/sh\nif [ "$1" = --version ]; then echo "campus-auth-router 0.1.0"; else echo \'{"kind":"failed","msg":"拒绝"}\'; fi\n')
        prog.chmod(0o755)
        script = RPC.read_text().replace('/usr/share/libubox/jshn.sh', str(jshn))
        script = script.replace('/usr/share/campus-auth-router/VERSION', str(self.base / 'VERSION'))
        script = script.replace('PROG=/usr/bin/$NAME', f'PROG={prog}')
        script = script.replace('PIDFILE=/var/run/$NAME.pid', f'PIDFILE={self.pid}')
        script = script.replace('STATUS_FILE=/var/run/$NAME/status.json', f'STATUS_FILE={self.snapshot}')
        script = script.replace('/etc/init.d/$NAME', str(init))
        self.rpc = self.base / 'rpc'
        self.rpc.write_text(script)
        self.env = {**os.environ, 'FIXTURE_STATE': str(self.state), 'FIXTURE_PROG': str(prog)}

    def set_state(self, **values):
        s = json.loads(self.state.read_text())
        s.update(values)
        self.state.write_text(json.dumps(s))

    def call(self, method):
        result = subprocess.run(['sh', str(self.rpc), 'call', method], input='{}',
                                text=True, capture_output=True, check=True, env=self.env)
        return json.loads(result.stdout)

    def test_start_stop_restart_persist_and_report_status(self):
        for method, enabled in [('start', True), ('restart', True), ('stop', False)]:
            self.assertTrue(self.call(method)['ok'])
            st = self.call('status')
            self.assertEqual(st['running'], enabled)
            self.assertEqual(st['enabled'], enabled)
            self.assertEqual(st['boot_enabled'], enabled)
            self.assertEqual(st['version'], '0.1.0')
        self.assertEqual(st['state'], 'stopped')
        self.assertEqual(st['next_check_secs'], 0)

    def test_version_metadata_and_uptime_countdown(self):
        now = int(float(Path('/proc/uptime').read_text().split()[0]))
        (self.base / 'VERSION').write_text('2.0.0\n')
        self.set_state(running=True)
        self.snapshot.write_text(json.dumps(dict(state='monitoring', next_check_secs=100,
                                                next_check_uptime=now+30)))
        result = self.call('status')
        self.assertEqual(result['version'], '2.0.0')
        self.assertTrue(25 <= result['next_check_secs'] <= 30)

    def test_missing_or_broken_snapshot_keeps_service_state(self):
        self.snapshot.write_text('broken')
        self.assertFalse(self.call('status')['running'])
        self.snapshot.unlink()
        self.assertEqual(self.call('status')['state'], 'stopped')

    def test_reused_pid_is_not_treated_as_daemon(self):
        self.set_state(running=True, matching=False)
        self.assertFalse(self.call('status')['running'])

    def test_failed_save_does_not_invoke_service(self):
        self.set_state(save_failure=True)
        self.assertFalse(self.call('start')['ok'])
        self.assertEqual(json.loads(self.state.read_text())['actions'], [])

    def test_init_failure_is_not_success(self):
        self.set_state(init_failure=True)
        self.assertFalse(self.call('start')['ok'])

    def test_queued_auth_reserves_distinct_result(self):
        self.set_state(running=True)
        first = self.call('auth')
        self.assertEqual(first['kind'], 'queued')
        slot = self.base / 'manual-12345'
        self.assertEqual(slot.read_text().strip(), first['request_id'])
        self.assertFalse(self.call('auth')['ok'])
        slot.unlink()
        self.assertNotEqual(self.call('auth')['request_id'], first['request_id'])

    def test_one_shot_auth_failure_is_not_success(self):
        result = self.call('auth')
        self.assertEqual(result['kind'], 'failed')
        self.assertFalse(result['ok'])

    def test_discover_failure_returns_one_json_object(self):
        prog = self.base / 'prog'
        error = {'ok': False, 'error': 'DNS unavailable'}
        prog.write_text("#!/bin/sh\necho '" + json.dumps(error) + "'\nexit 2\n")
        self.assertEqual(self.call('discover'), error)
        prog.write_text("#!/bin/sh\nexit 2\n")
        fallback = self.call('discover')
        self.assertFalse(fallback['ok'])
        self.assertTrue(fallback['error'])


if __name__ == '__main__':
    unittest.main()
