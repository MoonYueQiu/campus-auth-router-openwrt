# Campus Auth Router for OpenWrt

在路由器上登录校园网 Web 门户，通过中文 LuCI 界面选择学校模板、导入登录 HAR 或手动配置。守护进程检测上联状态，掉线后按退避间隔重新认证。当前源码版本为 **0.1.3**。

本项目基于 Yusakisakura 的 OpenWrt 移植，沿用其 Rust 守护、UCI、procd 与 LuCI 基础，并扩展了协议适配、学校模板、HAR 导入和 MIPS 设备支持。直接上游将 NekoMirra 的 Windows 项目列为原始来源。[直接上游](https://github.com/Yusakisakura/campus-auth-guardian-openwrt) · [来源与许可](docs/来源与许可.md)

当前维护者为 [MoonYueQiu](https://github.com/MoonYueQiu)。

## 协议与实测范围

| 协议 | 校园网验证 | 内置模板 |
| --- | --- | --- |
| Dr.COM 新版 ePortal JSONP | 已完成实际校园网登录测试 | 北京信息科技大学无线校园网、温州科技职业学院有线校园网 |
| SRun Web | 已完成实际校园网登录测试 | 洛阳职业技术学院无线校园网 |
| Dr.COM 老通道 POST | 待校园实测 | — |
| 锐捷 ePortal Classic / QuickAuth | 待校园实测 | — |
| 锐捷 SAM/SSO | 支持入口与身份页识别，仅做诊断 | — |
| 锐捷成都 CAS | 实验性登录，已通过模拟门户测试，待校园实测 | — |
| 飞Young 湖北新门户 / 旧版 WISPr | 待校园实测 | — |

手动认证与守护进程会在门户接受登录后检查上联是否放行。成都 CAS 需在锐捷门户变种中显式选择。

表中的校园实测指已测试的接入环境。即使协议相同，不同学校、校区或运营商也可能使用不同的认证地址、账号格式和加密参数。

## 安装与首次配置

1. 本版面向使用 opkg 的 OpenWrt / ImmortalWrt。在路由器上执行 `opkg print-architecture` 确认架构，从本仓库的 **Releases → Assets** 下载文件名以该架构结尾的 IPK。Redmi AC2100 对应 `mipsel_24kc`。
2. 在电脑的下载目录执行以下命令，将文件名替换为实际下载的版本，并填写自己的路由器管理地址。

   ```sh
   scp -O campus-auth-router_0.1.3-1_mipsel_24kc.ipk root@192.168.1.1:/tmp/
   ssh root@192.168.1.1 'opkg install /tmp/campus-auth-router_0.1.3-1_mipsel_24kc.ipk'
   ```

3. 打开 **LuCI → 服务 → 校园网认证 → 配置**。已有学校模板的用户，在「配置方式 → 协议模板 → 已导入的可用模板」选择学校，点「使用此模板」。也可以自动识别门户、在浏览器本地导入 HAR，或手动选择协议和认证地址。
4. 填写自己的校园账号和密码，核对运营商及最终账号，保存并应用。在「状态」页查看结果。若只想尝试一次，可先关闭守护、保存配置，再手动认证。

学校模板只保存可分享的参数。可在配置页下载通用样板，也可以导入、导出及删除自定义模板。[模板制作规范](docs/模板制作规范.md)

## 构建与验证

默认 HTTPS 构建要求 Rust 1.88 或更高版本。Rust 工作区位于 `crates/guardian`，OpenWrt 服务、rpcd 接口与 LuCI 页面位于 `openwrt/files`。发行构建默认启用 HTTPS。MIPS 构建需要 Rust nightly、rust-src 和 ImmortalWrt 的 mipsel musl 工具链，`TOOLCHAIN_ROOT` 指向含 `bin/mipsel-openwrt-linux-musl-gcc` 的目录。

```sh
rustup toolchain install nightly --component rust-src
TOOLCHAIN_ROOT=/path/to/toolchain sh scripts/build-ipk-linux.sh --target mipsel-unknown-linux-musl --arch mipsel_24kc
python3 scripts/verify-ipk.py
```

多架构打包可运行 `bash scripts/build-all.sh --arch x86_64`。省略架构时会构建 x86_64、ARMv7 和 AArch64，需要相应 Rust musl target、`rust-lld` 和目标架构的 C 编译器。MIPS 使用上面的专用命令。已有编译产物时，可用 `--no-build --arch <架构>` 单独打包。产物位于 `dist/`，可用 `python3 scripts/verify-ipk.py` 校验当前版本的 IPK。

运行本地回归需要 Rust、Node.js 和 Python 3。Rust 门户测试使用本机回环地址。

```sh
cargo test --workspace --locked -- --test-threads=1
for script in scripts/tests/*.js; do node "$script" || exit 1; done
python3 scripts/tests/test-service-control.py
cargo build --locked
python3 scripts/tests/test-drcom-dr1003.py
python3 scripts/tests/test-cuit-cas.py
python3 scripts/tests/test-uplink-ip.py
```

## 诊断与反馈

从 LuCI「诊断」查看认证结果，也可在路由器执行 `campus-auth-router validate` 校验配置，或执行 `campus-auth-router detect-ip` 检查认证使用的上联地址。反馈时请说明设备、固件、插件版本、协议、失败步骤和脱敏错误信息。公开反馈请移除账号、密码、Cookie、令牌和设备标识，原始登录 HAR 请保留在本机。

| 配置问题 | 可先检查的设置 |
| --- | --- |
| 上联未获取 IPv4 | 检查提示的接口、网线或无线中继连接、DHCP 租约和静态地址。多上联时可在「网络与守护」指定校园上联接口。守护进程每 5 秒复检，取得地址后恢复联网检测。 |
| 门户使用 HTTPS 或自定义端口 | 填写学校提供的完整登录地址。学校使用内部 CA 时，可在协议参数中指定 CA 文件。 |
| 锐捷 Classic 的密码或表单编码不确定 | 导入一次成功登录的 HAR，核对预览。抓包标明已加密时，仍需手动核对具体的 RSA 模式。 |
| 飞Young 登录失败 | 确认选中的是湖北新门户还是旧版 WISPr。湖北新门户需选对校园上联接口；WISPr 使用每日密码时，还需核对路由器日期和时区。 |

## 许可证

发行包附带 Rust 依赖的许可与源码地址，安装后位于 `/usr/share/campus-auth-router/THIRD-PARTY-NOTICES.txt.gz`。[第三方许可](THIRD-PARTY-NOTICES.txt)

本项目采用 MIT 许可证。安装包在 `/usr/share/campus-auth-router/LICENSE` 提供许可证原文。[LICENSE](LICENSE)

## 免责声明

请仅使用本工具将自己的设备接入已获授权使用的校园网，并遵守所在学校及网络运营商关于账号使用和路由器接入的规定。
