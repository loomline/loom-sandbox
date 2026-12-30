//! Acceptance tests: filtering proxy static allow/deny, dynamic approval
//! decisions (once/session/deny/timeout/non-interactive fail-closed), SOCKS5,
//! placeholder credential substitution, and TLS MITM response redaction.

#![allow(deprecated)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use loom_sandbox_core::{AuditLog, CredentialBinding, NetworkPolicy, SandboxPolicy};
use loom_sandbox_proxy::{
    ActiveCredential, CredentialStore, NetworkApprovalBrokerFn, NetworkApprovalDecision,
    NetworkApprovalRequest, ProxyConfig, ProxyHandle, start_proxy,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn start_http_echo_server() -> (u16, Arc<tokio::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let seen = Arc::clone(&seen_clone);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                let head = String::from_utf8_lossy(&buf[..pos + 4]).into_owned();
                                let content_length = head
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        k.eq_ignore_ascii_case("content-length")
                                            .then(|| v.trim().parse::<usize>().ok())
                                            .flatten()
                                    })
                                    .unwrap_or(0);
                                while buf.len() < pos + 4 + content_length {
                                    match stream.read(&mut chunk).await {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                                    }
                                }
                                break;
                            }
                        }
                    }
                }
                let request = String::from_utf8_lossy(&buf).into_owned();
                seen.lock().await.push(request.clone());
                let body = format!("echo:{request}");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, seen)
}

async fn http_via_proxy(proxy_port: u16, target: &str, extra_headers: &str, body: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let request = format!(
        "POST http://{target}/v1 HTTP/1.1\r\nHost: {target}\r\n{extra_headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await;
    String::from_utf8_lossy(&response).into_owned()
}

fn base_config(state_dir: &std::path::Path, session: &str, network: NetworkPolicy) -> ProxyConfig {
    let audit = Arc::new(AuditLog::new(state_dir, session));
    let policy = SandboxPolicy::workspace_default(std::env::temp_dir()).with_network(network);
    ProxyConfig::from_policy(
        session,
        &policy,
        audit,
        CredentialStore::empty(),
        state_dir.join(session),
    )
}

async fn start(config: ProxyConfig) -> ProxyHandle {
    start_proxy(config).await.unwrap()
}

#[tokio::test]
async fn static_allowlist_blocks_unknown_and_deny_blocks_all() {
    let dir = tempfile::tempdir().unwrap();
    let (upstream_port, _seen) = start_http_echo_server().await;
    let target = format!("127.0.0.1:{upstream_port}");

    // Deny policy blocks everything.
    let deny = start(base_config(dir.path(), "deny", NetworkPolicy::Deny)).await;
    let response = http_via_proxy(deny.port(), &target, "", "hi").await;
    assert!(response.contains("403 Forbidden"), "{response}");
    deny.shutdown();

    // Static allowlist permits listed host, denies other hosts.
    let allowlist = start(base_config(
        dir.path(),
        "allowlist",
        NetworkPolicy::Allowlist {
            domains: vec!["127.0.0.1".into()],
            dynamic_approval: false,
        },
    ))
    .await;
    let response = http_via_proxy(allowlist.port(), &target, "", "hi").await;
    assert!(response.contains("200 OK"), "{response}");
    assert!(response.contains("echo:"), "{response}");

    let response = http_via_proxy(allowlist.port(), "localhost:9", "", "hi").await;
    assert!(response.contains("403 Forbidden"), "{response}");

    // Direct IP not on allowlist is rejected even with dynamic approval enabled.
    let ip_deny = start(base_config(
        dir.path(),
        "ipdeny",
        NetworkPolicy::Allowlist {
            domains: vec!["example.com".into()],
            dynamic_approval: true,
        },
    ))
    .await;
    let mut config_calls = 0;
    let _ = &mut config_calls;
    let response = http_via_proxy(ip_deny.port(), &target, "", "hi").await;
    assert!(response.contains("403 Forbidden"), "{response}");
    ip_deny.shutdown();

    let audit = AuditLog::new(dir.path(), "deny");
    let records = audit.read_all().unwrap();
    assert!(records.iter().any(|r| r.event == "denied"));
}

#[tokio::test]
async fn dynamic_approval_decisions_and_fail_closed_paths() {
    let dir = tempfile::tempdir().unwrap();
    let (upstream_port, _seen) = start_http_echo_server().await;
    let target = format!("localhost:{upstream_port}");
    let network = || NetworkPolicy::Allowlist {
        domains: Vec::new(),
        dynamic_approval: true,
    };

    // AllowSession caches the domain for later connections.
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let mut config = base_config(dir.path(), "session", network());
    config.interactive = true;
    config.broker = Some(Arc::new(NetworkApprovalBrokerFn(
        move |req: NetworkApprovalRequest| {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            assert_eq!(req.host, "localhost");
            NetworkApprovalDecision::AllowSession
        },
    )));
    let proxy = start(config).await;
    assert!(
        http_via_proxy(proxy.port(), &target, "", "a")
            .await
            .contains("200 OK")
    );
    assert!(
        http_via_proxy(proxy.port(), &target, "", "b")
            .await
            .contains("200 OK")
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1, "AllowSession must cache");
    proxy.shutdown();

    // Deny blocks.
    let mut config = base_config(dir.path(), "userdeny", network());
    config.interactive = true;
    config.broker = Some(Arc::new(NetworkApprovalBrokerFn(
        |_: NetworkApprovalRequest| NetworkApprovalDecision::Deny,
    )));
    let proxy = start(config).await;
    let response = http_via_proxy(proxy.port(), &target, "", "a").await;
    assert!(response.contains("403 Forbidden"), "{response}");
    proxy.shutdown();

    // Timeout fails closed.
    struct SlowBroker;
    #[async_trait::async_trait]
    impl loom_sandbox_proxy::NetworkApprovalBroker for SlowBroker {
        async fn request_approval(
            &self,
            _request: NetworkApprovalRequest,
        ) -> Result<NetworkApprovalDecision, String> {
            tokio::time::sleep(Duration::from_millis(500)).await;
            Ok(NetworkApprovalDecision::AllowOnce)
        }
    }
    let mut config = base_config(dir.path(), "timeout", network());
    config.interactive = true;
    config.approval_timeout = Duration::from_millis(80);
    config.broker = Some(Arc::new(SlowBroker));
    let proxy = start(config).await;
    let response = http_via_proxy(proxy.port(), &target, "", "a").await;
    assert!(response.contains("403 Forbidden"), "{response}");
    proxy.shutdown();

    // Non-interactive never prompts and fails closed.
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let mut config = base_config(dir.path(), "noninteractive", network());
    config.interactive = false;
    config.broker = Some(Arc::new(NetworkApprovalBrokerFn(
        move |_: NetworkApprovalRequest| {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            NetworkApprovalDecision::AllowOnce
        },
    )));
    let proxy = start(config).await;
    let response = http_via_proxy(proxy.port(), &target, "", "a").await;
    assert!(response.contains("403 Forbidden"), "{response}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    proxy.shutdown();

    // Missing broker fails closed even in interactive mode.
    let mut config = base_config(dir.path(), "nobroker", network());
    config.interactive = true;
    let proxy = start(config).await;
    let response = http_via_proxy(proxy.port(), &target, "", "a").await;
    assert!(response.contains("403 Forbidden"), "{response}");
    proxy.shutdown();

    let records = AuditLog::new(dir.path(), "noninteractive")
        .read_all()
        .unwrap();
    assert!(records.iter().any(|r| {
        r.detail
            .as_deref()
            .unwrap_or("")
            .contains("non-interactive")
    }));
}

#[tokio::test]
async fn socks5_filters_hosts_and_tunnels_allowed() {
    let dir = tempfile::tempdir().unwrap();
    let (upstream_port, _seen) = start_http_echo_server().await;
    let proxy = start(base_config(
        dir.path(),
        "socks",
        NetworkPolicy::Allowlist {
            domains: vec!["127.0.0.1".into()],
            dynamic_approval: false,
        },
    ))
    .await;

    // Allowed tunnel.
    let mut stream = TcpStream::connect(("127.0.0.1", proxy.port()))
        .await
        .unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0]);
    let port_bytes = upstream_port.to_be_bytes();
    stream
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, port_bytes[0], port_bytes[1]])
        .await
        .unwrap();
    let mut connect_reply = [0u8; 10];
    stream.read_exact(&mut connect_reply).await.unwrap();
    assert_eq!(connect_reply[1], 0);
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut response)).await;
    let text = String::from_utf8_lossy(&response);
    assert!(text.contains("200 OK"), "{text}");

    // Denied tunnel.
    let mut stream = TcpStream::connect(("127.0.0.1", proxy.port()))
        .await
        .unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    stream.read_exact(&mut reply).await.unwrap();
    stream
        .write_all(&[
            5, 1, 0, 3, 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 80,
        ])
        .await
        .unwrap();
    let mut connect_reply = [0u8; 10];
    stream.read_exact(&mut connect_reply).await.unwrap();
    assert_eq!(connect_reply[1], 2);
    proxy.shutdown();
}

#[tokio::test]
async fn credential_placeholder_injected_for_allowed_host_and_redacted_back() {
    let dir = tempfile::tempdir().unwrap();
    let (upstream_port, seen) = start_http_echo_server().await;
    let target = format!("127.0.0.1:{upstream_port}");
    let store = CredentialStore::from_active(vec![ActiveCredential {
        env_var: "API_KEY".into(),
        placeholder: "loom_ph_token".into(),
        real_value: "real-secret-value".into(),
        allowed_hosts: vec!["127.0.0.1".into()],
    }]);
    let audit = Arc::new(AuditLog::new(dir.path(), "creds"));
    let policy = SandboxPolicy::workspace_default(std::env::temp_dir()).with_network(
        NetworkPolicy::Allowlist {
            domains: vec!["127.0.0.1".into()],
            dynamic_approval: false,
        },
    );
    let mut config =
        ProxyConfig::from_policy("creds", &policy, audit, store, dir.path().join("creds"));
    config.extra_upstream_ca_pem = None;
    let proxy = start(config).await;

    let env = proxy.env_overrides();
    assert_eq!(
        env.get("API_KEY").map(String::as_str),
        Some("loom_ph_token")
    );
    assert!(!env.values().any(|v| v.contains("real-secret-value")));
    assert!(env.contains_key("HTTP_PROXY"));
    assert!(env.contains_key("SSL_CERT_FILE"));
    assert!(std::path::Path::new(env.get("SSL_CERT_FILE").unwrap()).exists());

    let response = http_via_proxy(
        proxy.port(),
        &target,
        "Authorization: Bearer loom_ph_token\r\n",
        "token=loom_ph_token",
    )
    .await;
    assert!(
        !response.contains("real-secret-value"),
        "response must redact: {response}"
    );
    assert!(response.contains("[REDACTED]"), "{response}");
    let requests = seen.lock().await;
    let sent = requests.last().expect("upstream request");
    assert!(sent.contains("Bearer real-secret-value"), "{sent}");
    assert!(sent.contains("token=real-secret-value"), "{sent}");
    proxy.shutdown();
}

#[tokio::test]
async fn https_mitm_injects_credential_and_redacts_response() {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    use rustls::pki_types::PrivateKeyDer;
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();

    // Upstream test HTTPS server with its own CA.
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Test Upstream CA");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let upstream_ca_pem = ca_cert.pem();

    let mut leaf_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    leaf_params.is_ca = IsCa::ExplicitNoCa;
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
    let chain = vec![leaf_cert.der().clone(), ca_cert.der().clone()];
    let key = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        leaf_key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
    let seen_auth = Arc::new(std::sync::Mutex::new(String::new()));
    let seen_clone = Arc::clone(&seen_auth);
    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await
            && let Ok(mut tls) = acceptor.accept(stream).await
        {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                match tls.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            let request = String::from_utf8_lossy(&buf).into_owned();
            *seen_clone.lock().unwrap() = request;
            let body = "response echo real-secret-value";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(response.as_bytes()).await;
            let _ = tls.shutdown().await;
        }
    });

    let store = CredentialStore::from_active(vec![ActiveCredential {
        env_var: "API_KEY".into(),
        placeholder: "loom_ph_token".into(),
        real_value: "real-secret-value".into(),
        allowed_hosts: vec!["localhost".into()],
    }]);
    let audit = Arc::new(AuditLog::new(dir.path(), "mitm"));
    let policy = SandboxPolicy::workspace_default(std::env::temp_dir()).with_network(
        NetworkPolicy::Allowlist {
            domains: vec!["localhost".into()],
            dynamic_approval: false,
        },
    );
    let mut config =
        ProxyConfig::from_policy("mitm", &policy, audit, store, dir.path().join("mitm"));
    config.extra_upstream_ca_pem = Some(upstream_ca_pem);
    let proxy = start(config).await;

    // CONNECT through proxy.
    let mut tcp = TcpStream::connect(("127.0.0.1", proxy.port()))
        .await
        .unwrap();
    let connect = format!(
        "CONNECT localhost:{upstream_port} HTTP/1.1\r\nHost: localhost:{upstream_port}\r\n\r\n"
    );
    tcp.write_all(connect.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    assert!(
        String::from_utf8_lossy(&head).contains("200"),
        "{:?}",
        String::from_utf8_lossy(&head)
    );

    // TLS client trusting the proxy session CA.
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut proxy.ca_pem().as_bytes()).flatten() {
        roots.add(cert).unwrap();
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
    let server_name = rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
    let mut tls_client = connector.connect(server_name, tcp).await.unwrap();
    let request = "POST /v1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer loom_ph_token\r\nContent-Length: 0\r\n\r\n";
    tls_client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        tls_client.read_to_end(&mut response),
    )
    .await;
    let text = String::from_utf8_lossy(&response);
    assert!(text.contains("200 OK"), "{text}");
    assert!(!text.contains("real-secret-value"), "must redact: {text}");
    assert!(text.contains("[REDACTED]"), "{text}");
    let seen = seen_auth.lock().unwrap().clone();
    assert!(
        seen.contains("Bearer real-secret-value"),
        "upstream saw: {seen}"
    );
    proxy.shutdown();

    // CredentialBinding -> env var lookup helper check.
    let binding = CredentialBinding {
        env_var: "API_KEY".into(),
        placeholder: "p".into(),
        allowed_hosts: vec!["localhost".into()],
    };
    let store = CredentialStore::from_bindings_with(&[binding], |_| Some("v".into()));
    let env: BTreeMap<String, String> = store.sandbox_env().into_iter().collect();
    assert_eq!(env.get("API_KEY").map(String::as_str), Some("p"));
}

#[tokio::test]
async fn binary_bodies_survive_credential_injection_and_redaction() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let seen_clone = Arc::clone(&seen);
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..pos + 4]).into_owned();
                            let len = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            while buf.len() < pos + 4 + len {
                                match stream.read(&mut chunk).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                                }
                            }
                            break;
                        }
                    }
                }
            }
            *seen_clone.lock().unwrap() = buf;
            let body = b"\xff\x00BIN real-secret-value \xfe";
            let mut response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            response.extend_from_slice(body);
            let _ = stream.write_all(&response).await;
            let _ = stream.shutdown().await;
        }
    });

    let store = CredentialStore::from_active(vec![ActiveCredential {
        env_var: "API_KEY".into(),
        placeholder: "loom_ph_token".into(),
        real_value: "real-secret-value".into(),
        allowed_hosts: vec!["127.0.0.1".into()],
    }]);
    let audit = Arc::new(AuditLog::new(dir.path(), "binary"));
    let policy = SandboxPolicy::workspace_default(std::env::temp_dir()).with_network(
        NetworkPolicy::Allowlist {
            domains: vec!["127.0.0.1".into()],
            dynamic_approval: false,
        },
    );
    let proxy = start(ProxyConfig::from_policy(
        "binary",
        &policy,
        audit,
        store,
        dir.path().join("binary"),
    ))
    .await;

    let target = format!("127.0.0.1:{upstream_port}");
    let request_body = b"\xff\x00token=loom_ph_token\xfe";
    let head = format!(
        "POST http://{target}/v1 HTTP/1.1\r\nHost: {target}\r\nAuthorization: Bearer loom_ph_token\r\nContent-Length: {}\r\n\r\n",
        request_body.len()
    );
    let mut stream = TcpStream::connect(("127.0.0.1", proxy.port()))
        .await
        .unwrap();
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(request_body).await.unwrap();
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await;
    let body_start = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap();
    let head = String::from_utf8_lossy(&response[..body_start]);
    let declared = head
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .expect("response must keep Content-Length");
    let body = &response[body_start..];
    assert_eq!(
        declared,
        body.len(),
        "Content-Length must match redacted body"
    );
    assert!(body.starts_with(b"\xff\x00BIN "), "{body:?}");
    assert!(body.ends_with(b" \xfe"), "{body:?}");
    assert!(!body.windows(17).any(|w| w == b"real-secret-value"));
    let upstream = seen.lock().unwrap().clone();
    assert!(upstream.windows(17).any(|w| w == b"real-secret-value"));
    assert!(upstream.windows(4).any(|w| w == b"\xff\x00to"));
    assert!(upstream.ends_with(b"\xfe"));
    proxy.shutdown();
}

#[tokio::test]
async fn session_wildcards_and_reserved_proxy_env_are_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let (upstream_port, _seen) = start_http_echo_server().await;

    let mut config = base_config(
        dir.path(),
        "wildcard",
        NetworkPolicy::Allowlist {
            domains: Vec::new(),
            dynamic_approval: false,
        },
    );
    config.credentials = CredentialStore::from_active(vec![ActiveCredential {
        env_var: "HTTPS_PROXY".into(),
        placeholder: "placeholder".into(),
        real_value: "real".into(),
        allowed_hosts: vec!["localhost".into()],
    }]);
    let proxy = start(config).await;
    proxy.allow_session_domain("*.localhost");
    let target = format!("localhost:{upstream_port}");
    let response = http_via_proxy(proxy.port(), &target, "", "hi").await;
    assert!(response.contains("200 OK"), "{response}");

    let env = proxy.env_overrides();
    assert_eq!(
        env.get("HTTPS_PROXY").map(String::as_str),
        Some(proxy.proxy_url().as_str())
    );
    proxy.shutdown();
}

#[tokio::test]
async fn proxy_drop_preserves_unrelated_state_files() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("shared-state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("keep.txt"), b"keep").unwrap();
    let config = base_config(dir.path(), "drop-safe", NetworkPolicy::Deny);
    let mut config = config;
    config.state_dir = state.clone();
    let proxy = start(config).await;
    drop(proxy);
    assert_eq!(std::fs::read(state.join("keep.txt")).unwrap(), b"keep");
}

#[tokio::test]
async fn host_header_is_pinned_and_transfer_encoding_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let (upstream_port, seen) = start_http_echo_server().await;
    let target = format!("127.0.0.1:{upstream_port}");
    let proxy = start(base_config(
        dir.path(),
        "hostpin",
        NetworkPolicy::Allowlist {
            domains: vec!["127.0.0.1".into()],
            dynamic_approval: false,
        },
    ))
    .await;

    let mut stream = TcpStream::connect(("127.0.0.1", proxy.port()))
        .await
        .unwrap();
    let request = format!("GET http://{target}/ HTTP/1.1\r\nHost: evil.example\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await;
    assert!(String::from_utf8_lossy(&response).contains("200 OK"));
    let upstream = seen.lock().await.join("\n");
    assert!(!upstream.contains("Host: evil.example"), "{upstream}");
    assert!(upstream.contains(&format!("Host: {target}")), "{upstream}");

    let mut stream = TcpStream::connect(("127.0.0.1", proxy.port()))
        .await
        .unwrap();
    let smuggle = format!(
        "POST http://{target}/ HTTP/1.1\r\nHost: {target}\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n"
    );
    stream.write_all(smuggle.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await;
    assert!(
        String::from_utf8_lossy(&response).contains("400 Bad Request"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    proxy.shutdown();
}

#[tokio::test]
async fn redaction_prefers_longer_secret_values() {
    let store = CredentialStore::from_active(vec![
        ActiveCredential {
            env_var: "SHORT".into(),
            placeholder: "p1".into(),
            real_value: "abc".into(),
            allowed_hosts: vec!["localhost".into()],
        },
        ActiveCredential {
            env_var: "LONG".into(),
            placeholder: "p2".into(),
            real_value: "abcdef".into(),
            allowed_hosts: vec!["localhost".into()],
        },
    ]);
    let redacted = store.redact("value=abcdef");
    assert_eq!(redacted, "value=[REDACTED]");
}

async fn start_chunked_server() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let chunk1 = b"prefix real-sec";
            let chunk2 = b"ret-value suffix";
            let body = format!(
                "{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                chunk1.len(),
                String::from_utf8_lossy(chunk1),
                chunk2.len(),
                String::from_utf8_lossy(chunk2)
            );
            let response = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{body}"
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    port
}

fn decode_chunked_body(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let size_text = String::from_utf8_lossy(&rest[..pos]);
        let size =
            usize::from_str_radix(size_text.split(';').next().unwrap().trim(), 16).unwrap_or(0);
        rest = &rest[pos + 2..];
        if size == 0 || rest.len() < size {
            break;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size..];
        if rest.starts_with(b"\r\n") {
            rest = &rest[2..];
        }
    }
    out
}

#[tokio::test]
async fn chunked_response_redaction_survives_chunk_boundaries_and_reframes() {
    let dir = tempfile::tempdir().unwrap();
    let upstream_port = start_chunked_server().await;
    let store = CredentialStore::from_active(vec![ActiveCredential {
        env_var: "API_KEY".into(),
        placeholder: "loom_ph_token".into(),
        real_value: "real-secret-value".into(),
        allowed_hosts: vec!["127.0.0.1".into()],
    }]);
    let audit = Arc::new(AuditLog::new(dir.path(), "chunked"));
    let policy = SandboxPolicy::workspace_default(std::env::temp_dir()).with_network(
        NetworkPolicy::Allowlist {
            domains: vec!["127.0.0.1".into()],
            dynamic_approval: false,
        },
    );
    let proxy = start(ProxyConfig::from_policy(
        "chunked",
        &policy,
        audit,
        store,
        dir.path().join("chunked"),
    ))
    .await;
    let response = http_via_proxy(
        proxy.port(),
        &format!("127.0.0.1:{upstream_port}"),
        "",
        "hi",
    )
    .await;
    let raw = response.as_bytes();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]);
    let body_raw = &raw[split + 4..];
    let body = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked_body(body_raw)
    } else {
        body_raw.to_vec()
    };
    let body_text = String::from_utf8_lossy(&body);
    assert_eq!(body_text, "prefix [REDACTED] suffix", "head={head}");
    assert!(!response.contains("real-secret-value"), "{response}");
    assert!(
        head.to_ascii_lowercase().contains("content-length"),
        "reframed response must declare Content-Length: {head}"
    );
    proxy.shutdown();
}

#[tokio::test]
async fn compressed_responses_fail_closed_and_accept_encoding_is_stripped() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
    let seen = Arc::new(std::sync::Mutex::new(String::new()));
    let seen_clone = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            *seen_clone.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = b"compressed-real-secret-value";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                String::from_utf8_lossy(body)
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    let store = CredentialStore::from_active(vec![ActiveCredential {
        env_var: "API_KEY".into(),
        placeholder: "loom_ph_token".into(),
        real_value: "real-secret-value".into(),
        allowed_hosts: vec!["127.0.0.1".into()],
    }]);
    let audit = Arc::new(AuditLog::new(dir.path(), "gzip"));
    let policy = SandboxPolicy::workspace_default(std::env::temp_dir()).with_network(
        NetworkPolicy::Allowlist {
            domains: vec!["127.0.0.1".into()],
            dynamic_approval: false,
        },
    );
    let proxy = start(ProxyConfig::from_policy(
        "gzip",
        &policy,
        audit,
        store,
        dir.path().join("gzip"),
    ))
    .await;
    let response = http_via_proxy(
        proxy.port(),
        &format!("127.0.0.1:{upstream_port}"),
        "Accept-Encoding: gzip, br\r\n",
        "hi",
    )
    .await;
    assert!(
        !response.contains("compressed-real-secret-value"),
        "compressed response must not leak through: {response}"
    );
    assert!(
        response.contains("502 Bad Gateway"),
        "unsupported encoded response must fail closed: {response}"
    );
    let request = seen.lock().unwrap().clone();
    assert!(
        !request.to_ascii_lowercase().contains("accept-encoding"),
        "proxy must strip Accept-Encoding: {request}"
    );
    proxy.shutdown();
}

#[tokio::test]
async fn placeholder_in_request_path_is_injected_and_redacted() {
    let dir = tempfile::tempdir().unwrap();
    let (upstream_port, seen) = start_http_echo_server().await;
    let target = format!("127.0.0.1:{upstream_port}");
    let store = CredentialStore::from_active(vec![ActiveCredential {
        env_var: "API_KEY".into(),
        placeholder: "loom_ph_token".into(),
        real_value: "real-secret-value".into(),
        allowed_hosts: vec!["127.0.0.1".into()],
    }]);
    let audit = Arc::new(AuditLog::new(dir.path(), "path"));
    let policy = SandboxPolicy::workspace_default(std::env::temp_dir()).with_network(
        NetworkPolicy::Allowlist {
            domains: vec!["127.0.0.1".into()],
            dynamic_approval: false,
        },
    );
    let proxy = start(ProxyConfig::from_policy(
        "path",
        &policy,
        audit,
        store,
        dir.path().join("path"),
    ))
    .await;
    let mut stream = TcpStream::connect(("127.0.0.1", proxy.port()))
        .await
        .unwrap();
    let request =
        format!("GET http://{target}/q?token=loom_ph_token HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await;
    let text = String::from_utf8_lossy(&response);
    assert!(!text.contains("real-secret-value"), "{text}");
    assert!(text.contains("[REDACTED]"), "{text}");
    let requests = seen.lock().await;
    let sent = requests.last().expect("upstream request");
    assert!(
        sent.contains("token=real-secret-value"),
        "path placeholder must be injected: {sent}"
    );
    proxy.shutdown();
}

#[test]
fn credential_substitution_is_single_pass_and_debug_redacts_secrets() {
    let store = CredentialStore::from_active(vec![
        ActiveCredential {
            env_var: "A".into(),
            placeholder: "loom_ph_1".into(),
            real_value: "real-one".into(),
            allowed_hosts: vec!["localhost".into()],
        },
        ActiveCredential {
            env_var: "B".into(),
            placeholder: "loom_ph_10".into(),
            real_value: "real-ten".into(),
            allowed_hosts: vec!["localhost".into()],
        },
    ]);
    assert_eq!(
        store.inject("localhost", "loom_ph_10 loom_ph_1"),
        "real-ten real-one"
    );
    let redact_only = CredentialStore::from_active(vec![ActiveCredential {
        env_var: "SHORT".into(),
        placeholder: "p".into(),
        real_value: "RED".into(),
        allowed_hosts: vec!["localhost".into()],
    }]);
    assert_eq!(redact_only.redact("RED"), "[REDACTED]");
    let debug = format!("{store:?}");
    assert!(!debug.contains("real-one"), "{debug}");
    assert!(!debug.contains("real-ten"), "{debug}");
}

#[tokio::test]
async fn truncated_upstream_response_fails_closed_without_reframing() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort",
                )
                .await;
            let _ = stream.shutdown().await;
        }
    });
    let proxy = start(base_config(
        dir.path(),
        "trunc",
        NetworkPolicy::Allowlist {
            domains: vec!["127.0.0.1".into()],
            dynamic_approval: false,
        },
    ))
    .await;
    let response = http_via_proxy(proxy.port(), &format!("127.0.0.1:{port}"), "", "hi").await;
    assert!(response.contains("502 Bad Gateway"), "{response}");
    assert!(!response.contains("short"), "{response}");
    proxy.shutdown();
}

#[tokio::test]
async fn head_response_preserves_content_length_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12345\r\nConnection: close\r\n\r\n")
                .await;
            let _ = stream.shutdown().await;
        }
    });
    let proxy = start(base_config(
        dir.path(),
        "head",
        NetworkPolicy::Allowlist {
            domains: vec!["127.0.0.1".into()],
            dynamic_approval: false,
        },
    ))
    .await;
    let mut stream = TcpStream::connect(("127.0.0.1", proxy.port()))
        .await
        .unwrap();
    let target = format!("127.0.0.1:{port}");
    let request = format!("HEAD http://{target}/ HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await;
    let text = String::from_utf8_lossy(&response);
    assert!(text.contains("200 OK"), "{text}");
    assert!(text.contains("Content-Length: 12345"), "{text}");
    proxy.shutdown();
}

#[tokio::test]
async fn legacy_numeric_ip_hosts_are_rejected_before_approval() {
    let dir = tempfile::tempdir().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let mut config = base_config(
        dir.path(),
        "numeric-ip",
        NetworkPolicy::Allowlist {
            domains: vec!["example.com".into()],
            dynamic_approval: true,
        },
    );
    config.interactive = true;
    config.broker = Some(Arc::new(NetworkApprovalBrokerFn(
        move |_: NetworkApprovalRequest| {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            NetworkApprovalDecision::AllowOnce
        },
    )));
    let proxy = start(config).await;
    let response = http_via_proxy(proxy.port(), "2130706433:80", "", "hi").await;
    assert!(response.contains("403 Forbidden"), "{response}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    proxy.shutdown();
}

#[tokio::test]
async fn shutdown_cancels_pending_approval_connections() {
    let dir = tempfile::tempdir().unwrap();
    let (upstream_port, _seen) = start_http_echo_server().await;
    struct SlowBroker;
    #[async_trait::async_trait]
    impl loom_sandbox_proxy::NetworkApprovalBroker for SlowBroker {
        async fn request_approval(
            &self,
            _request: NetworkApprovalRequest,
        ) -> Result<NetworkApprovalDecision, String> {
            tokio::time::sleep(Duration::from_secs(10)).await;
            Ok(NetworkApprovalDecision::AllowOnce)
        }
    }
    let mut config = base_config(
        dir.path(),
        "shutdown-cancel",
        NetworkPolicy::Allowlist {
            domains: Vec::new(),
            dynamic_approval: true,
        },
    );
    config.interactive = true;
    config.broker = Some(Arc::new(SlowBroker));
    let proxy = start(config).await;
    let port = proxy.port();
    let target = format!("localhost:{upstream_port}");
    let request = tokio::spawn(async move { http_via_proxy(port, &target, "", "hi").await });
    tokio::time::sleep(Duration::from_millis(150)).await;
    proxy.shutdown();
    let started = std::time::Instant::now();
    let _ = tokio::time::timeout(Duration::from_secs(1), request)
        .await
        .expect("shutdown must cancel pending approval connection");
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn connect_preserves_pipelined_bytes_sent_with_request() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let echo_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let _ = stream.write_all(&buf[..n]).await;
                }
            });
        }
    });
    let proxy = start(base_config(
        dir.path(),
        "connect-pipeline",
        NetworkPolicy::Allowlist {
            domains: vec!["127.0.0.1".into()],
            dynamic_approval: false,
        },
    ))
    .await;

    let mut stream = TcpStream::connect(("127.0.0.1", proxy.port()))
        .await
        .unwrap();
    let request = format!(
        "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\nPAYLOAD"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let mut head_buf = [0u8; 256];
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        assert!(!remaining.is_zero(), "timed out waiting for CONNECT echo");
        let n = tokio::time::timeout(remaining, stream.read(&mut head_buf))
            .await
            .expect("read timeout")
            .unwrap();
        assert!(n > 0);
        response.extend_from_slice(&head_buf[..n]);
        if response.windows(7).any(|w| w == b"PAYLOAD") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.ends_with("PAYLOAD"), "{text}");
    proxy.shutdown();
}

#[tokio::test]
async fn rewritten_responses_are_marked_connection_close() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
                )
                .await;
        }
    });
    let proxy = start(base_config(
        dir.path(),
        "conn-close",
        NetworkPolicy::Allowlist {
            domains: vec!["127.0.0.1".into()],
            dynamic_approval: false,
        },
    ))
    .await;
    let response = http_via_proxy(proxy.port(), &format!("127.0.0.1:{port}"), "", "").await;
    assert!(response.contains("200 OK"), "{response}");
    assert!(
        response.to_ascii_lowercase().contains("connection: close"),
        "{response}"
    );
    proxy.shutdown();
}

#[tokio::test]
async fn socks5_plain_http_credentials_are_injected_and_redacted() {
    let dir = tempfile::tempdir().unwrap();
    let (upstream_port, seen) = start_http_echo_server().await;
    let store = CredentialStore::from_active(vec![ActiveCredential {
        env_var: "API_KEY".into(),
        placeholder: "loom_ph_token".into(),
        real_value: "real-secret-value".into(),
        allowed_hosts: vec!["127.0.0.1".into()],
    }]);
    let audit = Arc::new(AuditLog::new(dir.path(), "socks-creds"));
    let policy = SandboxPolicy::workspace_default(std::env::temp_dir()).with_network(
        NetworkPolicy::Allowlist {
            domains: vec!["127.0.0.1".into()],
            dynamic_approval: false,
        },
    );
    let proxy = start(ProxyConfig::from_policy(
        "socks-creds",
        &policy,
        audit,
        store,
        dir.path().join("socks-creds"),
    ))
    .await;

    let mut stream = TcpStream::connect(("127.0.0.1", proxy.port()))
        .await
        .unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0]);
    let port_bytes = upstream_port.to_be_bytes();
    stream
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, port_bytes[0], port_bytes[1]])
        .await
        .unwrap();
    let mut connect_reply = [0u8; 10];
    stream.read_exact(&mut connect_reply).await.unwrap();
    assert_eq!(connect_reply[1], 0);
    stream
        .write_all(
            b"GET /v1 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer loom_ph_token\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await;
    let text = String::from_utf8_lossy(&response);
    assert!(text.contains("200 OK"), "{text}");
    assert!(!text.contains("real-secret-value"), "{text}");
    assert!(text.contains("[REDACTED]"), "{text}");
    let requests = seen.lock().await;
    let sent = requests.last().expect("upstream request");
    assert!(sent.contains("Bearer real-secret-value"), "{sent}");
    proxy.shutdown();
}

#[tokio::test]
async fn socks5_rejects_clients_that_do_not_offer_no_auth() {
    let dir = tempfile::tempdir().unwrap();
    let proxy = start(base_config(
        dir.path(),
        "socks-methods",
        NetworkPolicy::Allowlist {
            domains: vec!["127.0.0.1".into()],
            dynamic_approval: false,
        },
    ))
    .await;
    let mut stream = TcpStream::connect(("127.0.0.1", proxy.port()))
        .await
        .unwrap();
    stream.write_all(&[5, 1, 2]).await.unwrap();
    let mut reply = [0u8; 2];
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut reply)).await;
    assert_eq!(reply, [5, 0xff]);
    proxy.shutdown();
}

#[tokio::test]
async fn plain_http_upstream_connect_failure_returns_bad_gateway() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let closed_port = listener.local_addr().unwrap().port();
    drop(listener);
    let proxy = start(base_config(
        dir.path(),
        "bad-gateway",
        NetworkPolicy::Allowlist {
            domains: vec!["127.0.0.1".into()],
            dynamic_approval: false,
        },
    ))
    .await;
    let response = http_via_proxy(proxy.port(), &format!("127.0.0.1:{closed_port}"), "", "").await;
    assert!(response.contains("502 Bad Gateway"), "{response}");
    proxy.shutdown();
}

struct CountingObserver {
    denials: std::sync::atomic::AtomicUsize,
}

impl loom_sandbox_core::DenialObserver for CountingObserver {
    fn on_denial(&self, kind: loom_sandbox_core::DenyKind, _target: &str, _hint: &str) {
        assert_eq!(kind, loom_sandbox_core::DenyKind::Network);
        self.denials
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[tokio::test]
async fn proxy_denials_notify_session_observer() {
    let dir = tempfile::tempdir().unwrap();
    let observer = Arc::new(CountingObserver {
        denials: std::sync::atomic::AtomicUsize::new(0),
    });
    let mut config = base_config(dir.path(), "observer", NetworkPolicy::Deny);
    config.denial_observer = Some(observer.clone());
    let proxy = start(config).await;
    let (upstream_port, _seen) = start_http_echo_server().await;
    let target = format!("127.0.0.1:{upstream_port}");
    let response = http_via_proxy(proxy.port(), &target, "", "hi").await;
    assert!(response.contains("403 Forbidden"), "{response}");
    assert!(
        observer.denials.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "network denial must reach the session observer"
    );
    proxy.shutdown();
}
