#!/usr/bin/env python3
"""Verify current-release IPK containers, metadata, ELF architecture and LuCI."""
import gzip
import io
import json
from pathlib import Path
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]


def archive_files(blob):
    with tarfile.open(fileobj=io.BytesIO(blob), mode='r:*') as archive:
        return {member.name.removeprefix('./'): (member, archive.extractfile(member).read())
                for member in archive.getmembers() if member.isfile()}


def outer_files(blob):
    if not blob.startswith(b'!<arch>\n'):
        return {name: content for name, (_, content) in archive_files(blob).items()}
    files = {}
    pos = 8
    while pos < len(blob):
        header = blob[pos:pos + 60]
        assert len(header) == 60 and header[58:60] == b'`\n', 'invalid ar header'
        name = header[:16].decode('ascii').strip().rstrip('/')
        size = int(header[48:58].strip())
        start = pos + 60
        assert start + size <= len(blob), 'truncated ar member'
        files[name] = blob[start:start + size]
        pos = start + size + size % 2
    assert pos == len(blob), 'invalid ar length'
    return files


def verify(path):
    version = (ROOT / 'VERSION').read_text().strip()
    outer = outer_files(path.read_bytes())
    assert outer['debian-binary'] == b'2.0\n'
    control = archive_files(outer['control.tar.gz'])
    data = archive_files(outer['data.tar.gz'])
    metadata = dict(line.split(': ', 1) for line in control['control'][1].decode().splitlines()
                    if ': ' in line and not line.startswith(' '))
    assert data['usr/share/campus-auth-router/VERSION'][1].decode().strip() == version
    assert metadata['Package'] == 'campus-auth-router'
    assert metadata['Version'] == version + '-1'
    assert 'luci-base' in metadata['Depends']
    arch = metadata['Architecture']
    if arch == 'mipsel_24kc':
        assert 'libgcc' in metadata['Depends'], 'MIPS ELF requires libgcc_s.so.1'
    binary = data['usr/bin/campus-auth-router'][1]
    assert binary[:4] == b'\x7fELF' and binary[5] == 1, 'expected little-endian ELF'
    elf_targets = {
        'x86_64': (2, 62),
        'mipsel_24kc': (1, 8),
        'aarch64_cortex-a53': (2, 183),
        'aarch64_cortex-a72': (2, 183),
        'arm_cortex-a7_neon-vfpv4': (1, 40),
    }
    assert arch in elf_targets, f'unsupported package architecture: {arch}'
    elf_class, machine = elf_targets[arch]
    assert binary[4] == elf_class and int.from_bytes(binary[18:20], 'little') == machine
    assert version.encode() in binary, 'version stamp missing'
    assert binary == (ROOT / 'dist/bin' / f'campus-auth-router-{arch}').read_bytes()
    for name in ('usr/bin/campus-auth-router', 'etc/init.d/campus-auth-router',
                 'usr/libexec/rpcd/campus-auth-router', 'etc/hotplug.d/iface/90-campus-auth-router'):
        assert data[name][0].mode == 0o755, f'wrong executable permission: {name}'
    assert data['etc/config/campus-auth-router'][0].mode == 0o600
    assert control['conffiles'][1].splitlines() == [b'/etc/config/campus-auth-router']
    for name in ('preinst', 'postinst', 'prerm'):
        assert control[name][0].mode == 0o755
    acl = json.loads(data['usr/share/rpcd/acl.d/campus-auth-router.json'][1])
    assert 'template_list' in acl['campus-auth-router']['read']['ubus']['campus-auth-router']
    assert {'template_import', 'template_delete'} <= set(acl['campus-auth-router']['write']['ubus']['campus-auth-router'])
    assert data['lib/upgrade/keep.d/campus-auth-router'][1].strip() == b'/etc/campus-auth-router/templates.json'
    assert 'ruijie_services' in acl['campus-auth-router']['read']['ubus']['campus-auth-router']
    assert {'auth', 'start', 'stop', 'restart'} <= set(acl['campus-auth-router']['write']['ubus']['campus-auth-router'])
    overview = data['www/luci-static/resources/view/campus-auth-router/overview.js'][1].decode()
    assert all(label in overview for label in ('启动守护', '停止守护', '重启守护'))
    assert 'verify_manual' not in acl['campus-auth-router']['write']['ubus']['campus-auth-router']
    assert 'handleVerifyManual' not in overview
    settings = data['www/luci-static/resources/view/campus-auth-router/settings.js'][1].decode()
    for module in ('components', 'state', 'har', 'harimport', 'discovery', 'templates'):
        module_source = data[f'www/luci-static/resources/campus-auth-router/{module}.js'][1].decode()
        assert "'require baseclass';" in module_source, f'{module}.js must require LuCI baseclass'
        assert 'return baseclass.extend({' in module_source, f'{module}.js must export a valid LuCI class'
    assert all(field in settings for field in ('protocol', 'feiyoung_hbct',
               'feiyoung_client_type', 'feiyoung_pwd_type', 'feiyoung_keepalive',
               'feiyoung_keepalive_interval', '飞Young', '启用会话保活'))
    assert all(field in settings for field in ('account_prefix_mode', 'account_suffix_mode',
               'account_prefix', 'account_suffix', 'accountPreview', 'widget-change'))
    assert "account_prefix_mode: 'custom'" in settings and "account_suffix_mode: 'custom'" in settings
    assert 'maxlength = 64' in settings and 'accountComponentError' in settings
    assert 'range(1,86400)' in settings and 'range(30,3600)' in settings
    assert 'captcha_enabled' not in settings and 'captcha_type' not in settings
    for field in ('jsonp_user_agent', 'jsonp_accept_language', 'jsonp_auto_profile', 'login_page_url', 'status_url', 'tls_ca_file', 'portal_resolve_ip', 'allow_http_fallback'):
        assert field in settings, f'missing LuCI endpoint field: {field}'
    for field in ('ruijie_variant', 'ruijie_password_mode', 'ruijie_encoding', 'ruijie_service', 'ruijie_quickauth_suffix',
                  'feiyoung_wispr_prefix', 'feiyoung_wispr_password_mode', 'feiyoung_wispr_extra'):
        assert field in settings, f'missing LuCI Ruijie field: {field}'
    assert '锐捷 ePortal' in settings and '锐捷 ePortal' in overview
    assert "'sam_sso'" in settings and 'SAM/SSO 验证范围' in settings
    assert "'cuit_cas'" in settings and "'cuit_cas'" in overview
    assert 'SAM / SSO' in overview
    assert 'Dr.COM 新版 JSONP' in settings, 'missing Dr.COM protocol label'
    assert '飞Young 旧版 WISPr' in settings, 'missing WISPr protocol label'
    assert "form.HiddenValue, 'portal_preset'" in settings
    resources = 'www/luci-static/resources/campus-auth-router/'
    sample = json.loads(data[resources + 'template.json'][1])
    assert sample['version'] == 2 and sample['protocol'] == 'srun'
    assert data[resources + 'template-guide.md'][1] == (ROOT / 'docs/模板制作规范.md').read_bytes()
    templates = data['www/luci-static/resources/campus-auth-router/templates.js'][1].decode()
    assert '广东财经大学' not in templates and '北京信息科技大学' not in templates, 'school templates belong in the available library'
    assert '绑定出口' in overview and '最近保活' in overview
    assert '认证端点' in overview, 'status should continue to show the configured auth endpoint'
    assert 'method: \'discover\'' not in overview and 'loadConfig' not in overview
    assert "handleDetectIp" not in overview
    assert 'car-summary-grid' in overview and 'visibilitychange' in overview
    assert 'Dr.COM 新版 JSONP' in overview, 'missing Dr.COM status label'
    assert 'Dr.COM JSONP 参数规则' not in settings + overview
    menu = json.loads(data['usr/share/luci/menu.d/campus-auth-router.json'][1])
    assert not any('about' in key for key in menu), 'LuCI About route must be removed'
    assert 'admin/services/campus-auth-router/har-import' in menu, 'HAR import route is missing'
    visible = [item['title'] for key, item in menu.items() if key.count('/') == 3 and 'title' in item]
    assert visible == ['状态', '配置', '诊断']
    for key, item in menu.items():
        if item['action']['type'] == 'view':
            assert 'www/luci-static/resources/view/' + item['action']['path'] + '.js' in data
    assert 'harimport' in settings and 'discovery' in settings
    for name in ('harimport', 'discovery'):
        source = data[f'www/luci-static/resources/campus-auth-router/{name}.js'][1].decode()
        assert "'require uci';" not in source and 'this.fill' in source
    har_source = data[resources + 'har.js'][1].decode()
    assert 'samKind' in har_source and "delete patch.auth_url" in har_source
    assert 'www/luci-static/resources/view/campus-auth-router/about.js' not in data
    defaults = data['etc/config/campus-auth-router'][1].decode()
    assert "option feiyoung_keepalive_interval '300'" in defaults
    assert "option captcha_enabled" not in defaults
    assert "option protocol 'eportal_jsonp'" in defaults, 'existing default must be preserved'
    assert 'sam_sso' in defaults
    for option in ('jsonp_user_agent', 'jsonp_accept_language', 'jsonp_auto_profile', 'login_page_url', 'status_url', 'tls_ca_file', 'portal_resolve_ip', 'allow_http_fallback',
                   'ruijie_variant', 'ruijie_password_mode', 'ruijie_encoding', 'ruijie_service', 'ruijie_quickauth_suffix',
                   'feiyoung_wispr_prefix', 'feiyoung_wispr_password_mode', 'feiyoung_wispr_extra'):
        assert f"option {option} " in defaults, f'missing option: {option}'
    for name in ('source.json', 'UPSTREAM-LICENSE'):
        member = f'usr/share/campus-auth-router/feiyoung/{name}'
        assert data[member][1] == (ROOT / 'openwrt/files' / member).read_bytes(), f'outdated attribution: {name}'
    source = json.loads(data['usr/share/campus-auth-router/feiyoung/source.json'][1])
    assert source['commit'] == 'e4010bc21ed805e39771869b87616164201efb15'
    assert source['verification']['campus_network'] is False
    assert data['usr/share/campus-auth-router/LICENSE'][1] == (ROOT / 'LICENSE').read_bytes()
    notices = data['usr/share/campus-auth-router/THIRD-PARTY-NOTICES.txt.gz'][1]
    assert gzip.decompress(notices) == (ROOT / 'THIRD-PARTY-NOTICES.txt').read_bytes()
    log_view = data['www/luci-static/resources/view/campus-auth-router/log.js'][1].decode()
    assert all(field in log_view for field in ('关键词筛选', '暂停刷新', 'handleCopy', 'classify'))
    rpc = data['usr/libexec/rpcd/campus-auth-router'][1].decode()
    assert 'json_add_object "ruijie_services"' in rpc and '"$PROG" ruijie-services --json' in rpc
    assert "method: 'ruijie_services'" in settings
    assert 'schema_version' in rpc and 'service' in rpc and 'updated_at' in rpc
    postinst = control['postinst'][1].decode()
    assert '/tmp/luci-indexcache.*' in postinst
    assert b'.main.enabled' in control['postinst'][1], 'upgrade must preserve stop state'
    print(f'{path.name}: metadata / ELF / permissions / Chinese LuCI / ACL / Feiyoung provenance OK')


if __name__ == '__main__':
    paths = [Path(arg) for arg in sys.argv[1:]] or sorted((ROOT / 'dist').glob(f'campus-auth-router_{(ROOT / "VERSION").read_text().strip()}-1_*.ipk'))
    assert paths, 'no IPK files found'
    for candidate in paths:
        verify(candidate)
