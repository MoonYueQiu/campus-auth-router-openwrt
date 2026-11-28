//! 极简 HTTP/1.1 客户端：只为 ePortal 认证和连通性探测服务。
//!
//! HTTP 使用轻量 socket 实现，避免纯 HTTP 构建引入额外客户端依赖。
//! 启用 `tls` feature 后，HTTPS 由 ureq/rustls 处理，并引入 ring 的汇编与 C 构建要求。
//!
//! 未启用 `tls` feature 时只支持 `http://`。
//!
//! 语义约定：**只要请求完整走完，无论 HTTP 状态码是多少都返回 `Ok`**，
//! 由调用方自己看 `resp.status`。`Err` 只表示传输层失败（DNS / 连接 / IO）。

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// 响应体上限。连通性地址可能返回完整搜索首页（例如百度约 700 KiB），
/// 1 MiB 足以覆盖常见首页，同时避免把异常大响应读入路由器内存。
const MAX_BODY: usize = 1024 * 1024;

/// 读取响应头时的上限，防止对端不发 `\r\n\r\n` 导致内存无界增长。
const MAX_HEAD: usize = 32 * 1024;

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub device: String,
    pub ip: Ipv4Addr,
}

/// 通用 HTTP 传输选项。当前只服务 HTTPS CA 和门户 DNS 覆盖。
#[derive(Debug, Clone, Default)]
pub struct HttpOptions {
    pub tls_ca_file: Option<std::path::PathBuf>,
    pub portal_dns: Option<(String, Ipv4Addr)>,
}

impl HttpOptions {
    pub fn resolve_ip_for(&self, host: &str) -> Option<Ipv4Addr> {
        let (portal, ip) = self.portal_dns.as_ref()?;
        portal.eq_ignore_ascii_case(host).then_some(*ip)
    }
}

impl Response {
    /// 按名取响应头，大小写不敏感（部分门户返回小写 `location`）。
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug)]
pub enum Error {
    /// URL 无法解析
    BadUrl(String),
    /// 配置了 https 但构建时没开 `tls` feature
    TlsNotBuilt,
    /// CA 文件读取、解析或 TLS 配置失败
    Tls(String),
    /// 域名解析失败（认证刚生效时常见，DHCP/DNS 还没就绪）
    Dns(String),
    /// TCP 连接失败
    Connect(String),
    /// 收发过程中出错
    Io(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::BadUrl(u) => write!(f, "非法地址: {u}"),
            Error::TlsNotBuilt => write!(
                f,
                "配置了 https，但当前二进制未编译 TLS 支持（需 --features tls 重新构建）"
            ),
            Error::Tls(e) => write!(f, "TLS 配置失败: {e}"),
            Error::Dns(e) => write!(f, "DNS 解析失败: {e}"),
            Error::Connect(e) => write!(f, "连接失败: {e}"),
            Error::Io(e) => write!(f, "收发失败: {e}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

/// 解析 `scheme://host[:port][/path]`，返回 (scheme, host, port, path)。
///
/// 不做 IPv6 字面量支持 —— 校园网门户都是 IPv4，用不上，加了反而徒增分支。
pub fn parse_url(url: &str) -> Option<(Scheme, String, u16, String)> {
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let (scheme, rest) = if let Some(r) = url.strip_prefix("http://") {
        (Scheme::Http, r)
    } else {
        (Scheme::Https, url.strip_prefix("https://")?)
    };

    let rest = rest.split('#').next()?;
    let (hostport, path) = match rest.find(['/', '?']) {
        Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], rest[i..].to_string()),
        Some(i) => (&rest[..i], format!("/{}", &rest[i..])),
        None => (rest, "/".to_string()),
    };

    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => {
            let port: u16 = p.parse().ok()?;
            if port == 0 {
                return None; // 端口 0 无意义
            }
            (h, port)
        }
        None => (hostport, if scheme == Scheme::Https { 443 } else { 80 }),
    };

    if host.is_empty() || host.contains(['@', '[', ']', '\\']) {
        return None;
    }

    Some((scheme, host.to_string(), port, path.to_string()))
}

/// 发一个 GET 并读回响应。
pub fn get(url: &str, timeout: Duration) -> Result<Response, Error> {
    get_with(url, timeout, &HttpOptions::default())
}

/// 带 TLS/DNS 选项的 GET。
pub fn get_with(url: &str, timeout: Duration, options: &HttpOptions) -> Result<Response, Error> {
    get_with_headers(url, timeout, &[], options)
}

pub(crate) fn get_with_headers(
    url: &str,
    timeout: Duration,
    headers: &[(&str, &str)],
    options: &HttpOptions,
) -> Result<Response, Error> {
    request_impl(url, timeout, None, headers, None, options)
}

/// 发送 URL 编码表单；头字段由适配器提供，不记录表单正文。
pub fn post_form(
    url: &str,
    body: &str,
    headers: &[(&str, &str)],
    timeout: Duration,
) -> Result<Response, Error> {
    post_form_with(url, body, headers, timeout, &HttpOptions::default())
}

/// 带 TLS/DNS 选项的表单 POST。
pub fn post_form_with(
    url: &str,
    body: &str,
    headers: &[(&str, &str)],
    timeout: Duration,
    options: &HttpOptions,
) -> Result<Response, Error> {
    request_impl(url, timeout, Some(body), headers, None, options)
}

pub fn request_bound(
    url: &str,
    timeout: Duration,
    body: Option<&str>,
    headers: &[(&str, &str)],
    binding: Option<&Binding>,
) -> Result<Response, Error> {
    request_impl(
        url,
        timeout,
        body,
        headers,
        binding,
        &HttpOptions::default(),
    )
}

fn request_impl(
    url: &str,
    timeout: Duration,
    body: Option<&str>,
    headers: &[(&str, &str)],
    binding: Option<&Binding>,
    options: &HttpOptions,
) -> Result<Response, Error> {
    if headers
        .iter()
        .any(|(k, v)| k.contains(['\r', '\n']) || v.contains(['\r', '\n']))
    {
        return Err(Error::Io("非法 HTTP 头字段".into()));
    }
    let (scheme, host, port, path) =
        parse_url(url).ok_or_else(|| Error::BadUrl("请检查 HTTP(S) 地址格式".into()))?;

    if scheme == Scheme::Https {
        if binding.is_some() {
            return Err(Error::Io("本版绑定出口的 HTTP 会话不支持 HTTPS".into()));
        }
        return request_https(url, &host, port, timeout, body, headers, options);
    }

    let addr = format!("{host}:{port}");

    // 先解析再 connect_timeout：对端不可达时避免 SYN 重试挂 20s+
    let sockaddrs: Vec<_> = if let Some(ip) = options.resolve_ip_for(&host) {
        vec![SocketAddr::new(IpAddr::V4(ip), port)]
    } else {
        addr.to_socket_addrs()
            .map_err(|e| Error::Dns(e.to_string()))?
            .collect()
    };
    if sockaddrs.is_empty() {
        return Err(Error::Dns(format!("{addr} 无可用地址")));
    }

    let mut stream = None;
    let mut last_err = None;
    for sa in &sockaddrs {
        let connected = if let Some(binding) = binding {
            connect_bound(sa, timeout, binding)
        } else {
            TcpStream::connect_timeout(sa, timeout)
        };
        match connected {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let mut stream = stream.ok_or_else(|| {
        Error::Connect(format!(
            "{addr}: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "无可用地址".into())
        ))
    })?;

    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let method = if body.is_some() { "POST" } else { "GET" };
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n");
    if !headers
        .iter()
        .any(|(key, _)| key.eq_ignore_ascii_case("User-Agent"))
    {
        req.push_str(&format!("User-Agent: {}\r\n", user_agent()));
    }
    for (key, value) in headers {
        req.push_str(&format!("{key}: {value}\r\n"));
    }
    if let Some(body) = body {
        if !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
        {
            req.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
        }
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    if let Some(body) = body {
        req.push_str(body);
    }
    stream
        .write_all(req.as_bytes())
        .map_err(|e| Error::Io(format!("发送请求失败: {e}")))?;

    read_response(&mut stream)
}

#[cfg(target_os = "linux")]
fn connect_bound(
    addr: &SocketAddr,
    timeout: Duration,
    binding: &Binding,
) -> std::io::Result<TcpStream> {
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
    let SocketAddr::V4(addr) = addr else {
        return Err(std::io::Error::other("校园出口仅绑定 IPv4"));
    };
    // OwnedFd 在任何错误路径关闭 fd；地址数组按网络序存放。
    unsafe {
        let raw = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(raw);
        let check = |rc| {
            if rc < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        };
        if !binding.device.is_empty() {
            let name = std::ffi::CString::new(binding.device.as_str())
                .map_err(|_| std::io::Error::other("非法设备名称"))?;
            check(libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_ptr().cast(),
                name.as_bytes_with_nul().len() as libc::socklen_t,
            ))?;
        }
        let local = libc::sockaddr_in {
            sin_family: libc::AF_INET as _,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(binding.ip.octets()),
            },
            sin_zero: [0; 8],
        };
        check(libc::bind(
            raw,
            (&local as *const libc::sockaddr_in).cast(),
            std::mem::size_of_val(&local) as _,
        ))?;
        let flags = libc::fcntl(raw, libc::F_GETFL);
        check(flags)?;
        check(libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK))?;
        let remote = libc::sockaddr_in {
            sin_family: libc::AF_INET as _,
            sin_port: addr.port().to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(addr.ip().octets()),
            },
            sin_zero: [0; 8],
        };
        if libc::connect(
            raw,
            (&remote as *const libc::sockaddr_in).cast(),
            std::mem::size_of_val(&remote) as _,
        ) < 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINPROGRESS) {
                return Err(err);
            }
            let mut poll = libc::pollfd {
                fd: raw,
                events: libc::POLLOUT,
                revents: 0,
            };
            let deadline = std::time::Instant::now() + timeout;
            loop {
                let millis = deadline
                    .saturating_duration_since(std::time::Instant::now())
                    .as_millis()
                    .min(i32::MAX as u128) as i32;
                if millis == 0 {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
                let rc = libc::poll(&mut poll, 1, millis);
                if rc == 0 {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
                if rc > 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
            let mut error: libc::c_int = 0;
            let mut len = std::mem::size_of_val(&error) as libc::socklen_t;
            check(libc::getsockopt(
                raw,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut error as *mut libc::c_int).cast(),
                &mut len,
            ))?;
            if error != 0 {
                return Err(std::io::Error::from_raw_os_error(error));
            }
        }
        check(libc::fcntl(raw, libc::F_SETFL, flags))?;
        Ok(TcpStream::from_raw_fd(fd.into_raw_fd()))
    }
}

#[cfg(not(target_os = "linux"))]
fn connect_bound(_: &SocketAddr, _: Duration, _: &Binding) -> std::io::Result<TcpStream> {
    Err(std::io::Error::other("绑定校园出口需要 Linux"))
}

/// 把 socket 里剩下的数据读进来，切成响应头和响应体。
///
/// 停止条件（按优先级）：体收满 `Content-Length` / 体超 [`MAX_BODY`] / 对端关闭 /
/// 头部读完后读超时。最后一条是必需的：我们发的是 `Connection: close`，但对端未必遵守，
/// 那时若死等关闭就会白白耗掉一整个超时，把一次成功的探测误判成断网。
fn read_response(stream: &mut TcpStream) -> Result<Response, Error> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let mut head_end: Option<usize> = None;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    loop {
        // 头已读完，体要么收满 Content-Length，要么到上限，都该收手了
        if let Some(p) = head_end {
            let got = buf.len() - p;
            if got >= MAX_BODY || content_length.is_some_and(|cl| got >= cl) {
                break;
            }
            if is_chunked && buf[p..].ends_with(b"\r\n\r\n") && decode_chunked(&buf[p..]).is_ok() {
                break;
            }
        }

        match stream.read(&mut chunk) {
            Ok(0) => break, // 对端关闭
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if head_end.is_none() {
                    if let Some(p) = find_head_end(&buf) {
                        head_end = Some(p);
                        content_length = parse_content_length(&buf[..p]);
                        is_chunked = String::from_utf8_lossy(&buf[..p]).lines().any(|line| {
                            line.split_once(':').is_some_and(|(k, v)| {
                                k.eq_ignore_ascii_case("Transfer-Encoding")
                                    && v.trim().eq_ignore_ascii_case("chunked")
                            })
                        });
                        if is_chunked {
                            content_length = None;
                        }
                    } else if buf.len() >= MAX_HEAD {
                        break; // 对端迟迟不发 \r\n\r\n，放弃
                    }
                }
            }
            Err(e)
                if head_end.is_some()
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
            {
                break; // 头已经拿到了，体收多少算多少
            }
            Err(e) => return Err(Error::Io(format!("读取响应失败: {e}"))),
        }
    }

    let head_end = head_end.ok_or_else(|| Error::Io("响应头不完整".into()))?;
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let wire_body = &buf[head_end..];

    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| Error::Io(format!("无法解析状态行: {status_line}")))?;

    let headers: Vec<(String, String)> = lines
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((
                k.trim().to_string(),
                v.trim().trim_end_matches('\r').to_string(),
            ))
        })
        .collect();

    if let Some(encoding) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("Content-Encoding"))
    {
        if !encoding.1.eq_ignore_ascii_case("identity") {
            return Err(Error::Io(
                "门户忽略 identity 请求，返回未支持的压缩正文".into(),
            ));
        }
    }
    let chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("Transfer-Encoding") && v.eq_ignore_ascii_case("chunked")
    });
    if headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("Transfer-Encoding")
            && !v.eq_ignore_ascii_case("chunked")
            && !v.eq_ignore_ascii_case("identity")
    }) {
        return Err(Error::Io("不支持的 HTTP Transfer-Encoding".into()));
    }
    let body = if chunked {
        String::from_utf8_lossy(&decode_chunked(wire_body)?).into_owned()
    } else {
        if wire_body.len() > MAX_BODY
            || content_length.is_some_and(|n| n > MAX_BODY || wire_body.len() < n)
        {
            return Err(Error::Io("响应正文不完整或超过 1 MiB".into()));
        }
        String::from_utf8_lossy(wire_body).into_owned()
    };
    Ok(Response {
        status,
        headers,
        body,
    })
}

fn decode_chunked(mut wire: &[u8]) -> Result<Vec<u8>, Error> {
    let bad = || Error::Io("chunked 正文不完整或格式错误".into());
    let mut out = Vec::new();
    loop {
        let end = wire.windows(2).position(|w| w == b"\r\n").ok_or_else(bad)?;
        let line = std::str::from_utf8(&wire[..end]).map_err(|_| bad())?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| bad())?;
        wire = &wire[end + 2..];
        if size == 0 {
            if wire.starts_with(b"\r\n") || wire.windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(out);
            }
            return Err(bad());
        }
        if size > MAX_BODY - out.len() || wire.len() < size + 2 || &wire[size..size + 2] != b"\r\n"
        {
            return Err(bad());
        }
        out.extend_from_slice(&wire[..size]);
        wire = &wire[size + 2..];
    }
}

/// 找 `\r\n\r\n`，返回**响应体起始**下标。
fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// 从响应头里取 `Content-Length`。`Transfer-Encoding: chunked` 没有这个头，返回 None，
/// 此时只能读到对端关闭为止（有读超时兜底）。
fn parse_content_length(head: &[u8]) -> Option<usize> {
    String::from_utf8_lossy(head).lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| v.trim().parse().ok())?
    })
}

fn user_agent() -> String {
    format!("CampusAuthRouter/{}", env!("CARGO_PKG_VERSION"))
}

#[cfg(feature = "tls")]
fn tls_config(path: &std::path::Path) -> Result<std::sync::Arc<ureq::rustls::ClientConfig>, Error> {
    use ureq::rustls::pki_types::pem::PemObject;
    use ureq::rustls::pki_types::CertificateDer;

    let mut roots = ureq::rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(|e| Error::Tls(format!("读取 CA 文件失败: {e}")))?;
    for cert in certs {
        let cert = cert.map_err(|e| Error::Tls(format!("CA 证书格式错误: {e}")))?;
        roots
            .add(cert)
            .map_err(|e| Error::Tls(format!("CA 证书不受支持: {e}")))?;
    }
    let config = ureq::rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(std::sync::Arc::new(config))
}

#[cfg(feature = "tls")]
fn request_https(
    url: &str,
    host: &str,
    port: u16,
    timeout: Duration,
    body: Option<&str>,
    headers: &[(&str, &str)],
    options: &HttpOptions,
) -> Result<Response, Error> {
    let mut builder = ureq::AgentBuilder::new()
        .timeout_connect(timeout)
        .timeout(timeout)
        .redirects(0);
    if let Some(path) = &options.tls_ca_file {
        builder = builder.tls_config(tls_config(path)?);
    }
    if let Some(ip) = options.resolve_ip_for(host) {
        builder =
            builder.resolver(move |_host: &str| Ok(vec![SocketAddr::new(IpAddr::V4(ip), port)]));
    }
    let agent = builder.build();
    let mut request = if body.is_some() {
        agent.post(url)
    } else {
        agent.get(url)
    };
    for (key, value) in headers {
        request = request.set(key, value);
    }
    let result = match body {
        Some(body) => {
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
            {
                request = request.set("Content-Type", "application/x-www-form-urlencoded");
            }
            request.send_string(body)
        }
        None => request.call(),
    };
    let resp = match result {
        Ok(resp) | Err(ureq::Error::Status(_, resp)) => resp,
        Err(ureq::Error::Transport(error)) => return Err(classify_tls_error(&error, host, port)),
    };
    let status = resp.status();
    let mut headers = Vec::new();
    for name in resp.headers_names() {
        if !headers.iter().any(|(n, _)| n == &name) {
            headers.extend(
                resp.all(&name)
                    .into_iter()
                    .map(|v| (name.clone(), v.to_string())),
            );
        }
    }
    let body = read_tls_body(resp.into_reader())?;
    Ok(Response {
        status,
        headers,
        body,
    })
}

#[cfg(feature = "tls")]
fn read_tls_body(reader: impl Read) -> Result<String, Error> {
    let mut bytes = Vec::new();
    reader
        .take((MAX_BODY + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Io("HTTPS 响应读取失败".into()))?;
    if bytes.len() > MAX_BODY {
        return Err(Error::Io("HTTPS 响应超过大小上限".into()));
    }
    Ok(String::from_utf8(bytes)
        .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned()))
}

#[cfg(feature = "tls")]
fn classify_tls_error(error: &ureq::Transport, host: &str, port: u16) -> Error {
    use std::error::Error as _;
    // Transport 的 Display 包含完整请求 URL，JSONP 查询中有账号和密码。
    let endpoint = format!("{host}:{port}");
    if error.kind() == ureq::ErrorKind::Dns {
        return Error::Dns(format!("{endpoint}，请检查上联 DNS 或门户解析 IP"));
    }
    let cause = error.source().map(|s| s.to_string()).unwrap_or_default();
    let detail = format!("{} {cause}", error.message().unwrap_or_default()).to_ascii_lowercase();
    if ["certificate", "tls", "handshake", "invalid peer"]
        .iter()
        .any(|marker| detail.contains(marker))
    {
        Error::Tls(format!("{endpoint}，请检查门户证书和 CA 配置"))
    } else if error.kind() == ureq::ErrorKind::ConnectionFailed {
        Error::Connect(endpoint)
    } else {
        Error::Io(format!("{endpoint}（{}）", error.kind()))
    }
}

#[cfg(not(feature = "tls"))]
fn request_https(
    _url: &str,
    _host: &str,
    _port: u16,
    _timeout: Duration,
    _body: Option<&str>,
    _headers: &[(&str, &str)],
    _options: &HttpOptions,
) -> Result<Response, Error> {
    Err(Error::TlsNotBuilt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "tls")]
    #[test]
    fn https_body_read_is_bounded_and_propagates_failure() {
        assert_eq!(
            read_tls_body(std::io::repeat(b'a').take(MAX_BODY as u64))
                .unwrap()
                .len(),
            MAX_BODY
        );
        assert!(read_tls_body(std::io::repeat(b'a')).is_err());
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("read failed"))
            }
        }
        assert!(read_tls_body(Broken).is_err());
    }

    #[test]
    fn chunked_body_is_decoded_and_truncated_body_is_rejected() {
        assert_eq!(
            decode_chunked(b"3\r\nabc\r\n2;ext=1\r\nde\r\n0\r\n\r\n").unwrap(),
            b"abcde"
        );
        assert!(decode_chunked(b"3\r\nabc\r\n").is_err());
        assert!(decode_chunked(b"ffffffffffffffff\r\n").is_err());
        assert!(parse_url("http://user:pass@host/").is_none());
        assert_eq!(parse_url("http://campus?x=1").unwrap().3, "/?x=1");
    }

    #[cfg(feature = "tls")]
    #[test]
    fn https_dns_failure_displays_only_the_endpoint() {
        let agent = ureq::AgentBuilder::new()
            .resolver(|_: &str| Err(std::io::Error::other("test DNS failure")))
            .build();
        let url = "https://portal.example:802/login?user_account=student&user_password=secret";
        let Err(ureq::Error::Transport(error)) = agent.get(url).call() else {
            panic!("expected DNS failure")
        };
        let error = classify_tls_error(&error, "portal.example", 802);
        assert!(matches!(error, Error::Dns(_)));
        assert_eq!(
            error.to_string(),
            "DNS 解析失败: portal.example:802，请检查上联 DNS 或门户解析 IP"
        );
    }

    #[cfg(feature = "tls")]
    #[test]
    fn tls_config_reports_missing_ca() {
        assert!(tls_config(std::path::Path::new("/definitely/not/a/ca.pem")).is_err());
    }

    #[test]
    fn url_parse_basic() {
        assert_eq!(
            parse_url("http://www.baidu.com"),
            Some((Scheme::Http, "www.baidu.com".into(), 80, "/".into()))
        );
        assert_eq!(
            parse_url("http://10.0.0.1:801/a79.htm?x=1"),
            Some((Scheme::Http, "10.0.0.1".into(), 801, "/a79.htm?x=1".into()))
        );
    }

    #[test]
    fn url_parse_https_defaults_to_443() {
        assert_eq!(
            parse_url("https://example.com/x"),
            Some((Scheme::Https, "example.com".into(), 443, "/x".into()))
        );
    }

    #[test]
    fn url_parse_rejects_non_http_scheme() {
        assert_eq!(parse_url("ftp://x"), None);
        assert_eq!(parse_url("10.0.0.1"), None);
    }

    #[test]
    fn url_parse_edge_ports() {
        assert_eq!(
            parse_url("http://h:65535/"),
            Some((Scheme::Http, "h".into(), 65535, "/".into()))
        );
        assert_eq!(parse_url("http://h:0/"), None, "端口 0 无效");
        assert_eq!(parse_url("http://h:abc/"), None, "非数字端口");
        assert_eq!(parse_url("http:///x"), None, "空主机");
        assert_eq!(parse_url("http://h/x\r\nX-Injected: yes"), None);
    }

    #[test]
    fn url_parse_keeps_query_in_path() {
        assert_eq!(
            parse_url("http://h/a?b=c&d=e"),
            Some((Scheme::Http, "h".into(), 80, "/a?b=c&d=e".into()))
        );
    }

    #[test]
    fn head_end_finds_body_start() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
        assert_eq!(find_head_end(raw), Some(38));
        assert_eq!(find_head_end(b"HTTP/1.1 200 OK\r\n"), None);
    }

    #[test]
    fn header_lookup_is_case_insensitive() {
        let r = Response {
            status: 302,
            headers: vec![("location".into(), "http://x/".into())],
            body: String::new(),
        };
        assert_eq!(r.header("Location"), Some("http://x/"));
        assert_eq!(r.header("LOCATION"), Some("http://x/"));
        assert_eq!(r.header("X-Nope"), None);
    }

    #[test]
    fn content_length_parsing() {
        assert_eq!(
            parse_content_length(b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n"),
            Some(42)
        );
        assert_eq!(
            parse_content_length(b"HTTP/1.1 200 OK\r\ncontent-length:  7 \r\n"),
            Some(7)
        );
        assert_eq!(
            parse_content_length(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"),
            None
        );
        assert_eq!(parse_content_length(b"HTTP/1.1 200 OK\r\n"), None);
    }

    /// 起一个只会应答一次的假服务器，返回端口。`reply` 写完后连接**保持不关**。
    fn spawn_sticky_server(reply: &'static [u8]) -> u16 {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf); // 读掉请求行
                let _ = s.write_all(reply);
                let _ = s.flush();
                std::thread::sleep(Duration::from_secs(5)); // 故意不关连接
            }
        });
        port
    }

    #[test]
    fn stops_at_content_length_without_waiting_for_close() {
        // 回归：早期实现只在对端关闭时收手，遇到不遵守 Connection: close 的对端
        // 会白等一整个超时，把成功的探测误判成断网。
        let port = spawn_sticky_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
        let start = std::time::Instant::now();
        let resp = get(&format!("http://127.0.0.1:{port}/"), Duration::from_secs(3)).unwrap();
        let elapsed = start.elapsed();

        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, "hi");
        assert!(
            elapsed < Duration::from_secs(1),
            "不该等满超时: {elapsed:?}"
        );
    }

    #[test]
    fn incomplete_chunked_body_is_rejected() {
        // 长度未知（chunked）且对端不关连接：头已拿到就算成功，体收多少算多少
        let port = spawn_sticky_server(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n",
        );
        let start = std::time::Instant::now();
        let resp = get(
            &format!("http://127.0.0.1:{port}/"),
            Duration::from_millis(300),
        );
        assert!(resp.is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn https_without_tls_feature_is_a_clear_error() {
        // 默认构建下 https 应给出可操作的错误，而不是静默失败
        #[cfg(not(feature = "tls"))]
        assert!(matches!(
            get("https://example.com", Duration::from_secs(1)),
            Err(Error::TlsNotBuilt)
        ));
    }
}
