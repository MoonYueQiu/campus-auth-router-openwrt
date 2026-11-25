use guardian::{auth::AuthOutcome, discover, netcheck, srun, Config};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::time::Duration;

// 服务固定数量的请求，记录真实 HTTP 路径；不访问校园网或系统 DNS。
fn portal(responses: Vec<&'static str>) -> (u16, std::thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let worker = std::thread::spawn(move || {
        let mut paths = Vec::new();
        for response in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            paths.push(line.split_whitespace().nth(1).unwrap().to_owned());
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
            }
            stream.write_all(response.as_bytes()).unwrap();
        }
        paths
    });
    (port, worker)
}

#[test]
fn status_codes_distinguish_portal_outage_and_connectivity() {
    use netcheck::NetStatus::*;
    let (port, server) = portal(vec![
        "HTTP/1.1 511 Login required\r\n\r\n",
        "HTTP/1.1 503 Unavailable\r\n\r\n",
        "HTTP/1.1 204 No content\r\n\r\n",
    ]);
    let check = || netcheck::check(&format!("http://127.0.0.1:{port}/"), Duration::from_secs(2));
    assert!(matches!(check(), CaptivePortal { .. }));
    assert!(matches!(check(), Disconnected { reason } if reason.contains("503")));
    assert_eq!(check(), Connected);
    server.join().unwrap();
}

#[test]
fn discovery_uses_the_probe_host_then_follows_relative_redirects() {
    let page = "HTTP/1.1 200 OK\r\n\r\n<form action='/srun_portal'></form>";
    let (port, server) = portal(vec![
        "HTTP/1.1 302 Found\r\nLocation: login\r\n\r\n",
        page,
        page,
    ]);
    let cfg = Config {
        check_url: format!("http://127.0.0.1:{port}/campus/check"),
        auth_url: "http://portal.example".into(),
        portal_resolve_ip: Some("127.0.0.2".into()),
        ..Config::default()
    };
    let report = discover::run(&cfg).unwrap();
    assert_eq!(report["result_kind"], "portal");
    assert_eq!(
        report["portal_url"],
        format!("http://127.0.0.1:{port}/campus/login")
    );
    let direct = discover::run(&cfg).unwrap();
    assert_eq!(direct["result_kind"], "portal");
    assert_eq!(direct["config_patch"]["protocol"], "srun");
    assert_eq!(direct["config_patch"]["auth_url"], "");
    assert_eq!(
        server.join().unwrap(),
        ["/campus/check", "/campus/login", "/campus/check"]
    );
}

#[test]
fn srun_uses_portal_dns_for_both_requests() {
    let (port, server) = portal(vec![
        "HTTP/1.1 200 OK\r\n\r\ncb({\"challenge\":\"example-challenge\"})",
        "HTTP/1.1 200 OK\r\n\r\ncb({\"error\":\"ok\"})",
    ]);
    let cfg = Config {
        auth_url: format!("http://portal.invalid:{port}"),
        portal_resolve_ip: Some("127.0.0.1".into()),
        student_id: "example".into(),
        password: "example".into(),
        srun_auto_acid: false,
        srun_auto_enc: false,
        ..Config::default()
    };
    assert_eq!(
        srun::authenticate(&cfg, &["10.0.0.2".into()]),
        AuthOutcome::Success
    );
    let paths = server.join().unwrap();
    assert!(paths[0].starts_with("/cgi-bin/get_challenge?"));
    assert!(paths[1].starts_with("/cgi-bin/srun_portal?"));
}
