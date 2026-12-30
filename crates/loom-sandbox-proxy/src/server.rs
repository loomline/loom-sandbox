//! Local HTTP/CONNECT + SOCKS5 filtering proxy with dynamic domain approval and
//! TLS MITM Credential Injection Proxy.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use loom_sandbox_core::{
    AuditLog, AuditRecord, DenialObserver, DenyKind, NetworkPolicy, OWNER_MARKER_FILE,
    SandboxError, SandboxPolicy, mark_owned_dir, safe_session_component,
};
use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::approval::{NetworkApprovalBroker, NetworkApprovalDecision, NetworkApprovalRequest};
use crate::ca::{SessionCa, upstream_client_config};
use crate::creds::{CredentialStore, host_allowed, normalize_host};

const MAX_HEAD_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Configuration for one session-scoped filtering proxy.
pub struct ProxyConfig {
    pub session_id: String,
    pub network: NetworkPolicy,
    pub broker: Option<Arc<dyn NetworkApprovalBroker>>,
    pub approval_timeout: Duration,
    /// Non-interactive paths (headless, ACP, app-server) must leave this false
    /// so unknown domains fail closed without prompting.
    pub interactive: bool,
    pub audit: Arc<AuditLog>,
    pub credentials: CredentialStore,
    pub state_dir: PathBuf,
    pub extra_upstream_ca_pem: Option<String>,
    /// Optional per-session observer receiving every proxy network denial.
    pub denial_observer: Option<Arc<dyn DenialObserver>>,
}

impl ProxyConfig {
    pub fn from_policy(
        session_id: impl Into<String>,
        policy: &SandboxPolicy,
        audit: Arc<AuditLog>,
        credentials: CredentialStore,
        state_dir: PathBuf,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            network: policy.network.clone(),
            broker: None,
            approval_timeout: Duration::from_secs(60),
            interactive: false,
            audit,
            credentials,
            state_dir,
            extra_upstream_ca_pem: None,
            denial_observer: None,
        }
    }
}

struct ProxyState {
    session_id: String,
    network: NetworkPolicy,
    broker: Option<Arc<dyn NetworkApprovalBroker>>,
    approval_timeout: Duration,
    interactive: bool,
    audit: Arc<AuditLog>,
    session_allowed: Mutex<HashSet<String>>,
    credentials: CredentialStore,
    ca: SessionCa,
    upstream_tls: Arc<ClientConfig>,
    denial_observer: Option<Arc<dyn DenialObserver>>,
}

impl ProxyState {
    fn record_denial(&self, host: &str, detail: &str) {
        let _ = self.audit.append(AuditRecord::denial(
            self.session_id.clone(),
            DenyKind::Network,
            host.to_string(),
            detail,
        ));
        if let Some(observer) = &self.denial_observer {
            observer.on_denial(DenyKind::Network, host, detail);
        }
    }

    async fn authorize(&self, host: &str, port: u16, context: Option<&str>) -> bool {
        let host = normalize_host(host);
        match &self.network {
            NetworkPolicy::Deny => {
                self.record_denial(&host, "network policy is deny");
                false
            }
            NetworkPolicy::Allow => true,
            NetworkPolicy::Allowlist {
                domains,
                dynamic_approval,
            } => {
                if host_allowed(&host, domains) {
                    return true;
                }
                if let Ok(allowed) = self.session_allowed.lock() {
                    let domains: Vec<String> = allowed.iter().cloned().collect();
                    if host_allowed(&host, &domains) {
                        return true;
                    }
                }
                // Reject raw IP literals (including legacy numeric IPv4 forms
                // that getaddrinfo resolves to an address) unless explicitly
                // allowlisted above.
                if is_ip_literal(&host) {
                    self.record_denial(&host, "direct IP target is not allowlisted");
                    return false;
                }
                if !dynamic_approval {
                    self.record_denial(&host, "host not in static allowlist");
                    return false;
                }
                if !self.interactive {
                    self.record_denial(
                        &host,
                        "dynamic approval required but session is non-interactive (fail-closed)",
                    );
                    return false;
                }
                let Some(broker) = &self.broker else {
                    self.record_denial(&host, "no NetworkApprovalBroker configured (fail-closed)");
                    return false;
                };
                let request = NetworkApprovalRequest {
                    session_id: self.session_id.clone(),
                    host: host.clone(),
                    port,
                    context: context.map(str::to_string),
                };
                let decision =
                    tokio::time::timeout(self.approval_timeout, broker.request_approval(request))
                        .await;
                match decision {
                    Ok(Ok(NetworkApprovalDecision::AllowOnce)) => {
                        let _ = self.audit.append(
                            AuditRecord::now(self.session_id.clone(), "network_approved_once")
                                .with_target(host),
                        );
                        true
                    }
                    Ok(Ok(NetworkApprovalDecision::AllowSession)) => {
                        if let Ok(mut allowed) = self.session_allowed.lock() {
                            allowed.insert(host.clone());
                        }
                        let _ = self.audit.append(
                            AuditRecord::now(self.session_id.clone(), "network_approved_session")
                                .with_target(host),
                        );
                        true
                    }
                    Ok(Ok(NetworkApprovalDecision::Deny)) => {
                        self.record_denial(&host, "user denied outbound connection");
                        false
                    }
                    Ok(Err(err)) => {
                        self.record_denial(&host, &format!("approval broker error: {err}"));
                        false
                    }
                    Err(_) => {
                        self.record_denial(&host, "approval request timed out");
                        false
                    }
                }
            }
        }
    }
}

/// Running session-scoped proxy; dropping it does not stop the accept loop
/// until [`ProxyHandle::shutdown`] is called.
pub struct ProxyHandle {
    addr: SocketAddr,
    state: Arc<ProxyState>,
    ca_pem_path: PathBuf,
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for ProxyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyHandle")
            .field("addr", &self.addr)
            .finish()
    }
}

impl ProxyHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn proxy_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    pub fn ca_pem_path(&self) -> &std::path::Path {
        &self.ca_pem_path
    }

    pub fn ca_pem(&self) -> &str {
        self.state.ca.pem()
    }

    pub fn session_id(&self) -> &str {
        &self.state.session_id
    }

    pub fn is_interactive(&self) -> bool {
        self.state.interactive
    }

    /// Environment overrides injected into sandboxed processes for this proxy:
    /// proxy URLs, session CA trust variables, and credential placeholders
    /// (never real credential values).
    pub fn env_overrides(&self) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        for (key, value) in self.state.credentials.sandbox_env() {
            env.insert(key, value);
        }
        let url = self.proxy_url();
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            env.insert(key.to_string(), url.clone());
        }
        env.insert("NO_PROXY".to_string(), String::new());
        env.insert("no_proxy".to_string(), String::new());
        let ca_path = self.ca_pem_path.to_string_lossy().into_owned();
        for key in [
            "SSL_CERT_FILE",
            "NODE_EXTRA_CA_CERTS",
            "CURL_CA_BUNDLE",
            "REQUESTS_CA_BUNDLE",
        ] {
            env.insert(key.to_string(), ca_path.clone());
        }
        env
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Wait for the accept loop to finish after shutdown.
    pub async fn wait(mut self) {
        self.shutdown();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }

    /// Replace the session-level approved domain set enforced by this proxy.
    pub fn set_session_domains(&self, domains: &[String]) {
        if let Ok(mut allowed) = self.state.session_allowed.lock() {
            allowed.clear();
            for domain in domains {
                allowed.insert(normalize_host(domain));
            }
        }
    }

    /// Add one host to the session allowlist.
    pub fn allow_session_domain(&self, host: &str) {
        if let Ok(mut allowed) = self.state.session_allowed.lock() {
            allowed.insert(normalize_host(host));
        }
    }

    /// Remove one host from the session allowlist.
    pub fn revoke_session_domain(&self, host: &str) {
        if let Ok(mut allowed) = self.state.session_allowed.lock() {
            allowed.remove(&normalize_host(host));
        }
    }

    /// True when any credential binding applies to `host` (used by tests/diagnostics).
    pub fn has_credential_binding_for(&self, host: &str) -> bool {
        self.state.credentials.has_binding_for(host)
    }
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = &self.task {
            task.abort();
        }
        if let Some(dir) = self.ca_pem_path.parent() {
            let marker = dir.join(OWNER_MARKER_FILE);
            if marker.exists() {
                let _ = std::fs::remove_file(&self.ca_pem_path);
                let _ = std::fs::remove_file(&marker);
                let _ = std::fs::remove_dir(dir);
            }
        }
    }
}

/// Start the filtering proxy on a random loopback port.
pub async fn start_proxy(config: ProxyConfig) -> Result<ProxyHandle, SandboxError> {
    let ca = SessionCa::generate()?;
    let safe_session = safe_session_component(&config.session_id);
    let ca_dir = if config.state_dir.as_os_str().is_empty() {
        std::env::temp_dir()
            .join("loom-sandbox-proxy")
            .join(safe_session)
    } else {
        config.state_dir.clone()
    };
    mark_owned_dir(&ca_dir, std::process::id())?;
    let ca_pem_path = ca.write_pem(&ca_dir)?;
    let upstream_tls = upstream_client_config(config.extra_upstream_ca_pem.as_deref());
    let state = Arc::new(ProxyState {
        session_id: config.session_id,
        network: config.network,
        broker: config.broker,
        approval_timeout: config.approval_timeout,
        interactive: config.interactive,
        audit: config.audit,
        session_allowed: Mutex::new(HashSet::new()),
        credentials: config.credentials,
        ca,
        upstream_tls,
        denial_observer: config.denial_observer,
    });
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|err| SandboxError::execution(format!("bind proxy listener: {err}")))?;
    let addr = listener
        .local_addr()
        .map_err(|err| SandboxError::execution(format!("proxy local_addr: {err}")))?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let loop_state = Arc::clone(&state);
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let conn_state = Arc::clone(&loop_state);
                            let mut conn_shutdown = shutdown_rx.clone();
                            tokio::spawn(async move {
                                tokio::select! {
                                    _ = handle_connection(stream, conn_state) => {}
                                    _ = async {
                                        while conn_shutdown.changed().await.is_ok() {
                                            if *conn_shutdown.borrow() {
                                                break;
                                            }
                                        }
                                    } => {}
                                }
                            });
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });
    Ok(ProxyHandle {
        addr,
        state,
        ca_pem_path,
        shutdown_tx,
        task: Some(task),
    })
}

async fn handle_connection(stream: TcpStream, state: Arc<ProxyState>) -> Result<(), SandboxError> {
    let mut peek = [0u8; 1];
    let n = stream
        .peek(&mut peek)
        .await
        .map_err(|err| SandboxError::execution(format!("proxy peek: {err}")))?;
    if n == 0 {
        return Ok(());
    }
    if peek[0] == 0x05 {
        handle_socks5(stream, state).await
    } else {
        handle_http(stream, state).await
    }
}

async fn handle_http(mut client: TcpStream, state: Arc<ProxyState>) -> Result<(), SandboxError> {
    let (head, leftover) = match read_http_head(&mut client).await {
        Ok(head) => head,
        Err(_) => return Ok(()),
    };
    if validate_head(&head).is_err() {
        let _ = client
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    }
    let Some((method, target, version)) = parse_request_line(&head) else {
        let _ = client
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    };
    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_host_port(&target, 443) else {
            let _ = client
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        };
        if !state.authorize(&host, port, Some("CONNECT")).await {
            let _ = client
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }
        let normalized = normalize_host(&host);
        let upstream = match TcpStream::connect((normalized.as_str(), port)).await {
            Ok(stream) => stream,
            Err(_) => {
                let _ = client.write_all(BAD_GATEWAY_RESPONSE).await;
                return Ok(());
            }
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|err| SandboxError::execution(format!("write CONNECT response: {err}")))?;
        client.flush().await.ok();
        if state.credentials.has_binding_for(&normalized) {
            let first = match leftover.first().copied() {
                Some(byte) => Some(byte),
                None => peek_first_byte(&client).await,
            };
            if first == Some(0x16) {
                return mitm_https(
                    PrefixedStream::new(client, leftover),
                    &normalized,
                    port,
                    state,
                    upstream,
                )
                .await;
            }
            return mitm_plain_http(
                PrefixedStream::new(client, leftover),
                &normalized,
                port,
                state,
                upstream,
            )
            .await;
        }
        return copy_tunnel(client, upstream, leftover).await;
    }

    // Plain HTTP proxy request.
    let (host, port) = match target_host_port(&target, &head) {
        Some(pair) => pair,
        None => {
            let _ = client
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }
    };
    if !state.authorize(&host, port, Some(method.as_str())).await {
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }
    let request = match read_http_request_with_body(&head, leftover, &mut client).await {
        Ok(request) => request,
        Err(_) => {
            let _ = client
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }
    };
    let normalized = normalize_host(&host);
    let authority = host_header_value(&normalized, port, 80);
    let rewritten = rewrite_request(
        &state,
        &normalized,
        &method,
        &target,
        &version,
        request,
        Some(&authority),
    );
    let mut upstream = match TcpStream::connect((normalized.as_str(), port)).await {
        Ok(stream) => stream,
        Err(_) => {
            let _ = client.write_all(BAD_GATEWAY_RESPONSE).await;
            return Ok(());
        }
    };
    if upstream.write_all(&rewritten).await.is_err() {
        let _ = client.write_all(BAD_GATEWAY_RESPONSE).await;
        return Ok(());
    }
    upstream.flush().await.ok();
    let Some(response) = read_http_response(&mut upstream, &method).await else {
        let _ = client.write_all(BAD_GATEWAY_RESPONSE).await;
        return Ok(());
    };
    let Some(rewritten) = rewrite_http_response(
        &response,
        &state.credentials,
        method.eq_ignore_ascii_case("HEAD"),
    ) else {
        let _ = client.write_all(BAD_GATEWAY_RESPONSE).await;
        return Ok(());
    };
    client
        .write_all(&rewritten)
        .await
        .map_err(|err| SandboxError::execution(format!("write client: {err}")))?;
    client.flush().await.ok();
    Ok(())
}

async fn mitm_https<S>(
    client: S,
    host: &str,
    port: u16,
    state: Arc<ProxyState>,
    upstream_tcp: TcpStream,
) -> Result<(), SandboxError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let server_config = state.ca.server_config_for(host)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
    let mut tls_client = match tokio::time::timeout(IO_TIMEOUT, acceptor.accept(client)).await {
        Ok(Ok(stream)) => stream,
        _ => return Ok(()),
    };
    let (head, leftover) = match read_http_head(&mut tls_client).await {
        Ok(head) => head,
        Err(_) => return Ok(()),
    };
    if validate_head(&head).is_err() {
        return Ok(());
    }
    let Some((method, target, version)) = parse_request_line(&head) else {
        return Ok(());
    };
    let request = read_http_request_with_body(&head, leftover, &mut tls_client).await?;
    let authority = host_header_value(host, port, 443);
    let rewritten = rewrite_request(
        &state,
        host,
        &method,
        &target,
        &version,
        request,
        Some(&authority),
    );
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|err| SandboxError::execution(format!("invalid SNI host {host}: {err}")))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::clone(&state.upstream_tls));
    let mut upstream_tls = connector
        .connect(server_name, upstream_tcp)
        .await
        .map_err(|err| SandboxError::execution(format!("upstream TLS handshake: {err}")))?;
    upstream_tls
        .write_all(&rewritten)
        .await
        .map_err(|err| SandboxError::execution(format!("write upstream TLS: {err}")))?;
    upstream_tls.flush().await.ok();
    let Some(response) = read_http_response(&mut upstream_tls, &method).await else {
        let _ = tls_client.write_all(BAD_GATEWAY_RESPONSE).await;
        tls_client.shutdown().await.ok();
        return Ok(());
    };
    let Some(rewritten) = rewrite_http_response(
        &response,
        &state.credentials,
        method.eq_ignore_ascii_case("HEAD"),
    ) else {
        let _ = tls_client.write_all(BAD_GATEWAY_RESPONSE).await;
        tls_client.shutdown().await.ok();
        return Ok(());
    };
    tls_client
        .write_all(&rewritten)
        .await
        .map_err(|err| SandboxError::execution(format!("write client TLS: {err}")))?;
    tls_client.flush().await.ok();
    tls_client.shutdown().await.ok();
    Ok(())
}

async fn peek_first_byte(stream: &TcpStream) -> Option<u8> {
    let mut byte = [0u8; 1];
    match tokio::time::timeout(IO_TIMEOUT, stream.peek(&mut byte)).await {
        Ok(Ok(1)) => Some(byte[0]),
        _ => None,
    }
}

async fn mitm_plain_http<S>(
    mut client: S,
    host: &str,
    port: u16,
    state: Arc<ProxyState>,
    mut upstream: TcpStream,
) -> Result<(), SandboxError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (head, leftover) = match read_http_head(&mut client).await {
        Ok(head) => head,
        Err(_) => return Ok(()),
    };
    if validate_head(&head).is_err() {
        let _ = client
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    }
    let Some((method, target, version)) = parse_request_line(&head) else {
        let _ = client
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    };
    if method.eq_ignore_ascii_case("CONNECT") {
        let _ = client
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    }
    let request = match read_http_request_with_body(&head, leftover, &mut client).await {
        Ok(request) => request,
        Err(_) => {
            let _ = client
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }
    };
    let authority = host_header_value(host, port, if port == 80 { 80 } else { 443 });
    let rewritten = rewrite_request(
        &state,
        host,
        &method,
        &target,
        &version,
        request,
        Some(&authority),
    );
    upstream
        .write_all(&rewritten)
        .await
        .map_err(|err| SandboxError::execution(format!("write upstream: {err}")))?;
    upstream.flush().await.ok();
    let Some(response) = read_http_response(&mut upstream, &method).await else {
        let _ = client.write_all(BAD_GATEWAY_RESPONSE).await;
        return Ok(());
    };
    let Some(rewritten) = rewrite_http_response(
        &response,
        &state.credentials,
        method.eq_ignore_ascii_case("HEAD"),
    ) else {
        let _ = client.write_all(BAD_GATEWAY_RESPONSE).await;
        return Ok(());
    };
    client
        .write_all(&rewritten)
        .await
        .map_err(|err| SandboxError::execution(format!("write client: {err}")))?;
    client.flush().await.ok();
    let _ = client.shutdown().await;
    Ok(())
}

struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let remaining = &this.prefix[this.pos..];
            let take = remaining.len().min(buf.remaining());
            if take > 0 {
                buf.put_slice(&remaining[..take]);
                this.pos += take;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

async fn copy_tunnel(
    mut client: TcpStream,
    mut upstream: TcpStream,
    initial_client_bytes: Vec<u8>,
) -> Result<(), SandboxError> {
    if !initial_client_bytes.is_empty() {
        upstream
            .write_all(&initial_client_bytes)
            .await
            .map_err(|err| {
                SandboxError::execution(format!("write pipelined tunnel bytes: {err}"))
            })?;
        upstream.flush().await.ok();
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

async fn handle_socks5(mut client: TcpStream, state: Arc<ProxyState>) -> Result<(), SandboxError> {
    let mut greeting = [0u8; 2];
    if client.read_exact(&mut greeting).await.is_err() || greeting[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    if client.read_exact(&mut methods).await.is_err() {
        return Ok(());
    }
    // No-auth only; refuse clients that do not offer method 0.
    if !methods.contains(&0) {
        client.write_all(&[5, 0xff]).await.ok();
        return Ok(());
    }
    client.write_all(&[5, 0]).await.ok();
    let mut req = [0u8; 4];
    if client.read_exact(&mut req).await.is_err() || req[0] != 5 {
        return Ok(());
    }
    let cmd = req[1];
    let host = match req[3] {
        1 => {
            let mut addr = [0u8; 4];
            if client.read_exact(&mut addr).await.is_err() {
                return Ok(());
            }
            std::net::Ipv4Addr::from(addr).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            if client.read_exact(&mut len).await.is_err() {
                return Ok(());
            }
            let mut domain = vec![0u8; len[0] as usize];
            if client.read_exact(&mut domain).await.is_err() {
                return Ok(());
            }
            String::from_utf8_lossy(&domain).into_owned()
        }
        4 => {
            let mut addr = [0u8; 16];
            if client.read_exact(&mut addr).await.is_err() {
                return Ok(());
            }
            std::net::Ipv6Addr::from(addr).to_string()
        }
        _ => return Ok(()),
    };
    let mut port_bytes = [0u8; 2];
    if client.read_exact(&mut port_bytes).await.is_err() {
        return Ok(());
    }
    let port = u16::from_be_bytes(port_bytes);
    if cmd != 1 {
        client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok();
        return Ok(());
    }
    if !state.authorize(&host, port, Some("SOCKS5 CONNECT")).await {
        client.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok();
        return Ok(());
    }
    let normalized = normalize_host(&host);
    let upstream = match TcpStream::connect((normalized.as_str(), port)).await {
        Ok(stream) => stream,
        Err(_) => {
            client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok();
            return Ok(());
        }
    };
    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok();
    if state.credentials.has_binding_for(&normalized) {
        if peek_first_byte(&client).await == Some(0x16) {
            return mitm_https(client, &normalized, port, state, upstream).await;
        }
        return mitm_plain_http(client, &normalized, port, state, upstream).await;
    }
    copy_tunnel(client, upstream, Vec::new()).await
}

async fn read_http_head<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(String, Vec<u8>), std::io::Error> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed before headers",
            ));
        }
        buffer.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buffer) {
            let head = String::from_utf8_lossy(&buffer[..pos]).into_owned();
            let leftover = buffer[pos..].to_vec();
            return Ok((head, leftover));
        }
        if buffer.len() > MAX_HEAD_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP headers too large",
            ));
        }
    }
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn valid_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn validate_head(head: &str) -> Result<(), ()> {
    if head.contains('\0') || head.contains('\u{fffd}') {
        return Err(());
    }
    let bytes = head.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'\r' && bytes.get(index + 1) != Some(&b'\n') {
            return Err(());
        }
        if *byte == b'\n' && index > 0 && bytes[index - 1] != b'\r' {
            return Err(());
        }
    }
    let lines: Vec<&str> = head.split("\r\n").collect();
    let Some(request_line) = lines.first() else {
        return Err(());
    };
    let mut request_parts = request_line.split(' ');
    let Some(method) = request_parts.next() else {
        return Err(());
    };
    let Some(target) = request_parts.next() else {
        return Err(());
    };
    let Some(version) = request_parts.next() else {
        return Err(());
    };
    if request_parts.next().is_some()
        || target.contains(char::is_whitespace)
        || !valid_token(method)
        || !(version == "HTTP/1.0" || version == "HTTP/1.1")
    {
        return Err(());
    }
    let mut content_length: Option<&str> = None;
    let mut host_count = 0usize;
    for line in lines.iter().skip(1) {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(());
        }
        let Some((key, value)) = line.split_once(':') else {
            return Err(());
        };
        if !valid_token(key.trim()) {
            return Err(());
        }
        let value = value.trim();
        if value.bytes().any(|b| b < 0x20 && b != b'\t' || b == 0x7f) {
            return Err(());
        }
        if key.trim().eq_ignore_ascii_case("transfer-encoding") {
            return Err(());
        }
        if key.trim().eq_ignore_ascii_case("content-length") {
            if value.is_empty() || value.bytes().any(|b| !b.is_ascii_digit()) {
                return Err(());
            }
            if content_length.is_some() {
                return Err(());
            }
            content_length = Some(value);
        }
        if key.trim().eq_ignore_ascii_case("host") {
            host_count += 1;
            if host_count > 1 {
                return Err(());
            }
        }
    }
    Ok(())
}

/// Detect direct IP literals and legacy numeric IPv4 forms (`2130706433`,
/// `0x7f000001`, `0177.0.0.1`, `127.1`) that resolver libraries map to an IP.
fn is_ip_literal(host: &str) -> bool {
    let host = normalize_host(host);
    if host.is_empty() {
        return false;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if host.contains(':') {
        return false;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    parts.iter().all(|part| {
        let part = part.trim();
        if part.is_empty() {
            return false;
        }
        if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            part.bytes().all(|b| b.is_ascii_digit())
        }
    })
}

fn host_header_value(host: &str, port: u16, default_port: u16) -> String {
    let host_part = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == default_port {
        host_part
    } else {
        format!("{host_part}:{port}")
    }
}

const BAD_GATEWAY_RESPONSE: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

fn find_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(2).position(|window| window == b"\r\n")
}

fn decode_chunked_body(body: &[u8]) -> Option<Vec<u8>> {
    let mut rest = body;
    let mut out = Vec::new();
    loop {
        let line_end = find_crlf(rest)?;
        let size_line = std::str::from_utf8(&rest[..line_end]).ok()?;
        let size_text = size_line.split(';').next()?.trim();
        if size_text.is_empty() || !size_text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let size = usize::from_str_radix(size_text, 16).ok()?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            // Consume optional trailers until the terminating empty line.
            loop {
                if rest.starts_with(b"\r\n") {
                    return Some(out);
                }
                let trailer_end = find_crlf(rest)?;
                rest = &rest[trailer_end + 2..];
            }
        }
        if size > MAX_BODY_BYTES || rest.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size..];
        if !rest.starts_with(b"\r\n") {
            return None;
        }
        rest = &rest[2..];
    }
}

/// Rewrite an upstream response so credentials can never be echoed back:
/// decode chunked framing, redact headers/status/body, refuse unsupported
/// content encodings when credentials are configured, and emit exact
/// Content-Length (preserving bodiless HEAD/204/304 metadata).
fn rewrite_http_response(
    response: &[u8],
    credentials: &CredentialStore,
    head_request: bool,
) -> Option<Vec<u8>> {
    let Some(pos) = response.windows(4).position(|window| window == b"\r\n\r\n") else {
        return Some(credentials.redact_bytes(response));
    };
    let body_start = pos + 4;
    let head = String::from_utf8_lossy(&response[..pos]);
    let mut lines = head.lines();
    let status_line_raw = lines.next().unwrap_or("HTTP/1.1 200 OK");
    let status_line = credentials.redact(status_line_raw);
    let status_code = status_line_raw
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let bodyless = head_request || status_code == 204 || status_code == 304;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut chunked = false;
    let mut unsupported_transfer_encoding = false;
    let mut had_content_length = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            headers.push((String::new(), credentials.redact(line)));
            continue;
        };
        let key_trim = key.trim();
        if key_trim.eq_ignore_ascii_case("content-length") {
            had_content_length = true;
            if bodyless {
                headers.push((key_trim.to_string(), value.trim().to_string()));
            }
            continue;
        }
        if key_trim.eq_ignore_ascii_case("transfer-encoding") && !bodyless {
            for part in value.split(',') {
                let part = part.trim();
                if part.eq_ignore_ascii_case("chunked") {
                    chunked = true;
                } else if !part.is_empty() && !part.eq_ignore_ascii_case("identity") {
                    unsupported_transfer_encoding = true;
                }
            }
            continue;
        }
        if key_trim.eq_ignore_ascii_case("connection")
            || key_trim.eq_ignore_ascii_case("keep-alive")
            || key_trim.eq_ignore_ascii_case("proxy-connection")
        {
            continue;
        }
        if key_trim.eq_ignore_ascii_case("content-encoding") && !bodyless {
            let is_identity = value
                .split(',')
                .all(|part| part.trim().is_empty() || part.trim().eq_ignore_ascii_case("identity"));
            if !is_identity && !credentials.is_empty() {
                // Encoded bodies cannot be reliably redacted or rewritten.
                return None;
            }
        }
        headers.push((key_trim.to_string(), credentials.redact(value.trim())));
    }
    if unsupported_transfer_encoding && !credentials.is_empty() {
        return None;
    }
    let body = if bodyless {
        Vec::new()
    } else {
        let raw_body = &response[body_start..];
        let decoded = if chunked {
            decode_chunked_body(raw_body)?
        } else {
            raw_body.to_vec()
        };
        credentials.redact_bytes(&decoded)
    };
    let mut out = Vec::with_capacity(response.len());
    out.extend_from_slice(status_line.as_bytes());
    out.extend_from_slice(b"\r\n");
    for (key, value) in headers {
        if key.is_empty() {
            out.extend_from_slice(value.as_bytes());
        } else {
            out.extend_from_slice(key.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value.as_bytes());
        }
        out.extend_from_slice(b"\r\n");
    }
    if !bodyless && (had_content_length || chunked || !body.is_empty()) {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(&body);
    Some(out)
}

fn parse_request_line(head: &str) -> Option<(String, String, String)> {
    let line = head.lines().next()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();
    Some((method, target, version))
}

fn parse_host_port(target: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(rest) = target.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = rest[..end].to_string();
        let after = &rest[end + 1..];
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        return Some((host, port));
    }
    if let Some((host, port)) = target.rsplit_once(':')
        && port.parse::<u16>().is_ok()
    {
        return Some((host.to_string(), port.parse().ok()?));
    }
    Some((target.to_string(), default_port))
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    for line in head.lines().skip(1) {
        if let Some((key, value)) = line.split_once(':')
            && key.trim().eq_ignore_ascii_case(name)
        {
            return Some(value.trim());
        }
    }
    None
}

fn target_host_port(target: &str, head: &str) -> Option<(String, u16)> {
    if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        let authority = rest.split('/').next().unwrap_or(rest);
        return parse_host_port(authority, 80);
    }
    let host_header = header_value(head, "Host")?;
    parse_host_port(host_header, 80)
}

struct HttpRequest {
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn read_http_request_with_body<S: AsyncRead + Unpin>(
    head: &str,
    leftover: Vec<u8>,
    stream: &mut S,
) -> Result<HttpRequest, SandboxError> {
    let mut headers = Vec::new();
    for line in head.lines().skip(1) {
        if let Some((key, value)) = line.split_once(':') {
            headers.push((key.trim().to_string(), value.trim().to_string()));
        }
    }
    let content_length = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        return Err(SandboxError::execution("request body too large"));
    }
    let mut body = leftover;
    body.truncate(body.len().min(content_length));
    while body.len() < content_length {
        let mut chunk = vec![0u8; content_length - body.len()];
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|err| SandboxError::execution(format!("read request body: {err}")))?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(HttpRequest { headers, body })
}

fn rewrite_request(
    state: &ProxyState,
    host: &str,
    method: &str,
    target: &str,
    version: &str,
    request: HttpRequest,
    host_override: Option<&str>,
) -> Vec<u8> {
    let path = if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        match rest.find('/') {
            Some(idx) => rest[idx..].to_string(),
            None => "/".to_string(),
        }
    } else {
        target.to_string()
    };
    let normalized = normalize_host(host);
    let path = state.credentials.inject(&normalized, &path);
    let body_bytes = state.credentials.inject_bytes(&normalized, &request.body);
    let mut out = String::new();
    out.push_str(&format!("{method} {path} {version}\r\n"));
    let mut saw_host = false;
    for (key, value) in &request.headers {
        if key.eq_ignore_ascii_case("connection")
            || key.eq_ignore_ascii_case("proxy-connection")
            || key.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        if key.eq_ignore_ascii_case("host") {
            saw_host = true;
            let host_value = host_override
                .map(str::to_string)
                .unwrap_or_else(|| host.to_string());
            out.push_str(&format!("Host: {host_value}\r\n"));
            continue;
        }
        if key.eq_ignore_ascii_case("transfer-encoding")
            || key.eq_ignore_ascii_case("te")
            || key.eq_ignore_ascii_case("trailer")
            || key.eq_ignore_ascii_case("upgrade")
            || key.eq_ignore_ascii_case("keep-alive")
            || key.eq_ignore_ascii_case("proxy-authorization")
            || key.eq_ignore_ascii_case("accept-encoding")
        {
            continue;
        }
        let injected = state.credentials.inject(&normalized, value);
        out.push_str(&format!("{key}: {injected}\r\n"));
    }
    if !saw_host {
        let host_value = host_override.unwrap_or(host);
        out.push_str(&format!("Host: {host_value}\r\n"));
    }
    if !body_bytes.is_empty() || !request.body.is_empty() {
        out.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    out.push_str("Connection: close\r\n\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(&body_bytes);
    bytes
}

/// Read one HTTP response with per-read idle timeouts, honouring
/// Content-Length/chunked framing. Any timeout, oversized body, or truncated
/// response returns `None` so the proxy fails closed instead of silently
/// re-framing a truncated 200.
async fn read_http_response<S: AsyncRead + Unpin>(stream: &mut S, method: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut head_end: Option<usize> = None;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut bodyless = false;
    loop {
        if let Some(end) = head_end {
            if bodyless {
                return Some(bytes[..end].to_vec());
            }
            if chunked {
                if decode_chunked_body(&bytes[end..]).is_some() {
                    return Some(bytes);
                }
            } else if let Some(length) = content_length
                && bytes.len() >= end.saturating_add(length)
            {
                return Some(bytes[..end + length].to_vec());
            }
        }
        match tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => {
                let end = head_end?;
                if bodyless {
                    return Some(bytes[..end].to_vec());
                }
                if chunked {
                    return decode_chunked_body(&bytes[end..]).map(|_| bytes);
                }
                if let Some(length) = content_length {
                    if bytes.len() >= end.saturating_add(length) {
                        return Some(bytes[..end + length].to_vec());
                    }
                    return None;
                }
                return Some(bytes);
            }
            Ok(Ok(n)) => {
                bytes.extend_from_slice(&chunk[..n]);
                if bytes.len() > MAX_BODY_BYTES + MAX_HEAD_BYTES {
                    return None;
                }
                if head_end.is_none() {
                    if let Some(pos) = find_header_end(&bytes) {
                        let head = String::from_utf8_lossy(&bytes[..pos - 4]).into_owned();
                        let mut lines = head.lines();
                        let status = lines
                            .next()
                            .and_then(|line| line.split_whitespace().nth(1))
                            .and_then(|code| code.parse::<u16>().ok())
                            .unwrap_or(0);
                        bodyless =
                            method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304;
                        for line in lines {
                            let Some((key, value)) = line.split_once(':') else {
                                continue;
                            };
                            let key = key.trim();
                            if key.eq_ignore_ascii_case("transfer-encoding") {
                                if value
                                    .split(',')
                                    .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
                                {
                                    chunked = true;
                                }
                            } else if key.eq_ignore_ascii_case("content-length")
                                && content_length.is_none()
                            {
                                content_length = value.trim().parse::<usize>().ok();
                            }
                        }
                        head_end = Some(pos);
                    } else if bytes.len() > MAX_HEAD_BYTES {
                        return None;
                    }
                }
            }
            Ok(Err(_)) | Err(_) => return None,
        }
    }
}
