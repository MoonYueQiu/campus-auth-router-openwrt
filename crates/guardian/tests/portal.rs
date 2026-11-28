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
fn discovery_reports_sam_identity_without_using_it_as_auth_base() {
    let (port, server) = portal(vec![
        "HTTP/1.1 302 Found\r\nLocation: /sam-sso/login?flowSessionId=private-token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n<html>identity login page</html>",
    ]);
    let cfg = Config {
        check_url: format!("http://127.0.0.1:{port}/check"),
        student_id: "20240001".into(),
        password: "example-secret".into(),
        ..Config::default()
    };
    let report = discover::run(&cfg).unwrap();
    assert_eq!(report["config_patch"]["protocol"], "ruijie_eportal");
    assert_eq!(report["config_patch"]["ruijie_variant"], "sam_sso");
    assert!(
        report["config_patch"].get("auth_url").is_none(),
        "独立身份域不能自动成为认证基址: {report}"
    );
    assert_eq!(report["detected"]["ruijie_sam_sso"], true);
    assert_eq!(report["detected"]["sam_sso_kind"], "/sam-sso/login");
    let text = report.to_string();
    assert!(!text.contains("private-token"));
    assert!(!text.contains("example-secret"));
    assert!(!text.contains("20240001"));
    let paths = server.join().unwrap();
    assert_eq!(paths.len(), 2);
    assert!(paths[0].starts_with("/check"));
    assert!(paths[1].starts_with("/sam-sso/login"));
}

#[test]
fn discovery_keeps_exact_entry_and_drops_semicolon_and_query() {
    let (port, server) = portal(vec![
        "HTTP/1.1 302 Found\r\nLocation: /portal/entry/pc/authenticate;jsessionid=private-token?flowSessionId=private-token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 23\r\nConnection: close\r\n\r\n<html>entry page</html>",
    ]);
    let cfg = Config {
        check_url: format!("http://127.0.0.1:{port}/check"),
        ..Config::default()
    };
    let report = discover::run(&cfg).unwrap();
    assert_eq!(report["config_patch"]["ruijie_variant"], "sam_sso");
    assert_eq!(
        report["config_patch"]["auth_url"],
        format!("http://127.0.0.1:{port}/portal/entry/pc/authenticate")
    );
    assert!(!report.to_string().contains("private-token"));
    assert!(!report.to_string().contains("flowSessionId"));
    let paths = server.join().unwrap();
    assert_eq!(paths.len(), 2);
    assert!(paths[1].starts_with("/portal/entry/pc/authenticate;jsessionid="));
}

#[test]
fn discovery_uses_structural_iframe_but_not_plain_text() {
    let iframe = "<iframe src=\"/sam-sso/login\"></iframe>";
    let (port, server) = portal(vec![Box::leak(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{iframe}",
            iframe.len()
        )
        .into_boxed_str(),
    )]);
    let cfg = Config {
        check_url: format!("http://127.0.0.1:{port}/portal"),
        ..Config::default()
    };
    let report = discover::run(&cfg).unwrap();
    assert_eq!(report["detected"]["ruijie_sam_sso"], true);
    assert_eq!(report["detected"]["sam_sso_source"], "内嵌 iframe");
    assert_eq!(report["config_patch"]["ruijie_variant"], "sam_sso");
    assert!(report["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|warning| warning.as_str().unwrap_or("").contains("不下发账号密码")));
    server.join().unwrap();
}

#[test]
fn discovery_does_not_treat_text_or_query_paths_as_sam_entries() {
    let body = "<p>next=/sam-sso/login</p><script>var x='/cas-sso/login'</script>";
    let (port, server) = portal(vec![Box::leak(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_boxed_str(),
    )]);
    let cfg = Config {
        check_url: format!("http://127.0.0.1:{port}/portal?next=/portal/entry/pc/authenticate"),
        ..Config::default()
    };
    let report = discover::run(&cfg).unwrap();
    assert_eq!(report["detected"]["ruijie_sam_sso"], false);
    assert!(report["config_patch"].get("ruijie_variant").is_none());
    server.join().unwrap();
}

#[test]
fn discovery_checks_the_landing_redirect_and_keeps_only_a_fixed_entry() {
    for (landing, has_entry) in [("/portal/entry/pc/authenticate", true), ("/landing", false)] {
        let redirect = Box::leak(
            format!("HTTP/1.1 302 Found\r\nLocation: {landing}?wlanuserip=10.0.0.2\r\n\r\n")
                .into_boxed_str(),
        );
        let (port, server) = portal(vec![redirect,
            "HTTP/1.1 302 Found\r\nLocation: https://identity.example/cas-sso/login?ticket=private\r\n\r\nsrun drcom eportal",
        ]);
        let cfg = Config {
            check_url: format!("http://127.0.0.1:{port}/check?session=private"),
            ..Config::default()
        };
        let report = discover::run(&cfg).unwrap();
        let patch = report["config_patch"].as_object().unwrap();
        assert_eq!(patch["ruijie_variant"], "sam_sso");
        assert_eq!(report["detected"]["sam_sso_kind"], "/cas-sso/login");
        if has_entry {
            assert_eq!(
                patch["auth_url"],
                format!("http://127.0.0.1:{port}{landing}")
            );
        }
        assert_eq!(patch.len(), if has_entry { 3 } else { 2 });
        assert!(report["detected"]["jsonp_url"].is_null());
        assert!(!report.to_string().contains("private"));
        assert_eq!(server.join().unwrap().len(), 2);
    }
}

#[test]
fn relative_iframe_on_intercepted_check_page_is_not_a_fixed_school_url() {
    let (port, server) = portal(vec![
        "HTTP/1.1 200 OK\r\n\r\n<iframe src='/portal/entry/pc/authenticate'></iframe>",
    ]);
    let cfg = Config {
        check_url: format!("http://127.0.0.1:{port}/check"),
        auth_url: "http://portal.example/".into(),
        ..Config::default()
    };
    let report = discover::run(&cfg).unwrap();
    assert_eq!(report["config_patch"]["ruijie_variant"], "sam_sso");
    assert!(report["config_patch"].get("auth_url").is_none());
    assert_eq!(server.join().unwrap().len(), 1);
}

#[test]
fn discovery_keeps_old_sso_detection() {
    let (port, server) = portal(vec![
        "HTTP/1.1 200 OK\r\nContent-Length: 60\r\nConnection: close\r\n\r\n<html><script>location.href='/login_sso.jsp'</script></html>",
    ]);
    let cfg = Config {
        check_url: format!("http://127.0.0.1:{port}/portal"),
        ..Config::default()
    };
    let report = discover::run(&cfg).unwrap();
    assert_eq!(report["detected"]["ruijie_sso"], true);
    assert_eq!(report["detected"]["ruijie_sam_sso"], false);
    assert!(report["protocols"].to_string().contains("ruijie_sso"));
    server.join().unwrap();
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

#[test]
fn srun_http_errors_override_success_and_negative_online_messages() {
    for (response, expected) in [
        (
            "HTTP/1.1 500 Error\r\n\r\ncb({\"error\":\"ok\"})",
            "network_error",
        ),
        (
            "HTTP/1.1 200 OK\r\n\r\n{\"error\":\"not_online\"}",
            "failed",
        ),
        (
            "HTTP/1.1 200 OK\r\n\r\n{\"error\":\"ip_already_online_error\"}",
            "already_online",
        ),
    ] {
        let (port, server) = portal(vec![
            "HTTP/1.1 200 OK\r\n\r\n{\"challenge\":\"fixture\"}",
            response,
        ]);
        let cfg = Config {
            auth_url: format!("http://127.0.0.1:{port}"),
            student_id: "student".into(),
            password: "fixture".into(),
            srun_auto_acid: false,
            srun_auto_enc: false,
            ..Config::default()
        };
        assert_eq!(
            srun::authenticate(&cfg, &["10.0.0.2".into()]).to_json()["kind"],
            expected
        );
        assert_eq!(server.join().unwrap().len(), 2);
    }
}
