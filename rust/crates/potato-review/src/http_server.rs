//! On-demand loopback HTTP server (`127.0.0.1:0`) for `open_report`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;

use crate::state::{clean_canonical_path, confine_path};

/// Shared handle to the loopback report server.
#[derive(Debug, Clone)]
pub struct ReportServer {
    port: u16,
    routes: Arc<RwLock<BTreeMap<String, PathBuf>>>,
}

static SERVER: OnceLock<ReportServer> = OnceLock::new();

impl ReportServer {
    /// Starts or returns the singleton loopback HTTP server bound to `127.0.0.1:0`.
    pub async fn get_or_start() -> Result<Self, std::io::Error> {
        if let Some(existing) = SERVER.get() {
            return Ok(existing.clone());
        }
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let routes: Arc<RwLock<BTreeMap<String, PathBuf>>> = Arc::new(RwLock::new(BTreeMap::new()));
        let routes_bg = Arc::clone(&routes);

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let routes_conn = Arc::clone(&routes_bg);
                tokio::spawn(async move {
                    let _ = handle_connection(stream, routes_conn).await;
                });
            }
        });

        let server = Self { port, routes };
        let _ = SERVER.set(server.clone());
        Ok(server)
    }

    /// Registers a run directory and returns its loopback URL.
    pub async fn register_dir(&self, slug: &str, dir: PathBuf) -> String {
        self.routes.write().await.insert(slug.to_owned(), dir);
        format!("http://127.0.0.1:{}/{slug}/", self.port)
    }
}

fn decode_percent_path(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            let decoded = u8::try_from((hi << 4) | lo).ok()?;
            if decoded == 0 {
                return None;
            }
            out.push(decoded);
            i += 3;
        } else {
            if bytes[i] == 0 {
                return None;
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn resolve_confined_http_file(base_dir: &Path, raw_rel: &str) -> Result<Option<PathBuf>, ()> {
    if raw_rel.is_empty() {
        let candidate = confine_path(base_dir, "report.html").map_err(|_| ())?;
        return Ok(candidate.is_file().then_some(candidate));
    }
    // Reject extra leading slashes (`GET /<slug>//etc/passwd`), backslashes, and NUL bytes.
    if raw_rel.starts_with('/') || raw_rel.contains('\\') || raw_rel.contains('\0') {
        return Err(());
    }
    let decoded = decode_percent_path(raw_rel).ok_or(())?;
    if decoded.is_empty()
        || decoded.starts_with('/')
        || decoded.contains('\\')
        || decoded.contains('\0')
    {
        return Err(());
    }
    let rel_path = Path::new(&decoded);
    if rel_path.is_absolute() {
        return Err(());
    }
    for comp in rel_path.components() {
        match comp {
            Component::Normal(_) => {}
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => return Err(()),
        }
    }

    let canonical_base = clean_canonical_path(base_dir).map_err(|_| ())?;
    let mut cur = canonical_base.clone();
    for comp in rel_path.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) if meta.file_type().is_symlink() => return Err(()),
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(_) => return Err(()),
            }
        }
    }

    let confined = confine_path(base_dir, &decoded).map_err(|_| ())?;
    if !confined.starts_with(&canonical_base) {
        return Err(());
    }
    Ok(confined.is_file().then_some(confined))
}

async fn handle_connection(
    mut stream: TcpStream,
    routes: Arc<RwLock<BTreeMap<String, PathBuf>>>,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= 16 * 1024 {
            break;
        }
    }
    if buf.is_empty() {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf);
    let first_line = req.lines().next().unwrap_or_default();
    let mut req_parts = first_line.split_whitespace();
    let method = req_parts.next().unwrap_or("");
    let path_part = req_parts.next().unwrap_or("/");
    if !matches!(method, "GET" | "HEAD") {
        write_response(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            b"Method Not Allowed",
        )
        .await?;
        return Ok(());
    }
    let clean_path = path_part.split('?').next().unwrap_or("/");
    let trimmed = clean_path.strip_prefix('/').unwrap_or(clean_path);
    let mut segments = trimmed.splitn(2, '/');
    let slug = segments.next().unwrap_or("");
    let file_rel = segments.next().unwrap_or("");

    let dir_opt = routes.read().await.get(slug).cloned();
    let Some(base_dir) = dir_opt else {
        write_response(
            &mut stream,
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"Not Found",
        )
        .await?;
        return Ok(());
    };

    let Ok(resolved_opt) = resolve_confined_http_file(&base_dir, file_rel) else {
        write_response(
            &mut stream,
            "403 Forbidden",
            "text/plain; charset=utf-8",
            b"Forbidden",
        )
        .await?;
        return Ok(());
    };
    let Some(file_path) = resolved_opt else {
        write_response(
            &mut stream,
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"Not Found",
        )
        .await?;
        return Ok(());
    };

    let Ok(bytes) = fs::read(&file_path) else {
        write_response(
            &mut stream,
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"Not Found",
        )
        .await?;
        return Ok(());
    };

    let content_type = content_type_for(&file_path);
    let body = if method == "HEAD" {
        &[][..]
    } else {
        &bytes[..]
    };
    write_response_with_length(&mut stream, "200 OK", content_type, bytes.len(), body).await?;
    Ok(())
}

fn content_type_for(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()) {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("json" | "sarif") => "application/json; charset=utf-8",
        Some("md") => "text/markdown; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "application/javascript; charset=utf-8",
        _ => "application/octet-stream",
    }
}

async fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    write_response_with_length(stream, status, content_type, body.len(), body).await
}

async fn write_response_with_length(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    content_length: usize,
    body: &[u8],
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {content_length}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(header.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn http_get(addr: &str, req_path: &str) -> String {
        let mut conn = TcpStream::connect(addr).await.expect("connect");
        let req =
            format!("GET {req_path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        conn.write_all(req.as_bytes()).await.expect("write");
        let mut resp = String::new();
        conn.read_to_string(&mut resp).await.expect("read");
        resp
    }

    #[tokio::test]
    async fn loopback_server_serves_report_html_and_blocks_path_escapes() {
        let outer = tempfile::tempdir().expect("outer tempdir");
        let run_dir = outer.path().join("run");
        fs::create_dir_all(&run_dir).expect("mkdir run");
        fs::write(run_dir.join("report.html"), "<h1>Potato Report</h1>").expect("write html");
        fs::write(run_dir.join("report.md"), "# Potato").expect("write md");
        let secret_file = outer.path().join("secret.txt");
        fs::write(&secret_file, "TOP_SECRET").expect("write secret");

        let server = ReportServer::get_or_start().await.expect("start server");
        let url = server.register_dir("test-run", run_dir.clone()).await;
        assert!(url.starts_with("http://127.0.0.1:"));

        let addr = url
            .strip_prefix("http://")
            .expect("http")
            .split('/')
            .next()
            .expect("host:port");

        let ok_html = http_get(addr, "/test-run/").await;
        assert!(ok_html.starts_with("HTTP/1.1 200 OK"), "resp: {ok_html}");
        assert!(ok_html.contains("<h1>Potato Report</h1>"));

        let ok_md = http_get(addr, "/test-run/report.md").await;
        assert!(ok_md.starts_with("HTTP/1.1 200 OK"), "resp: {ok_md}");
        assert!(ok_md.contains("# Potato"));

        // Leading double-slash must NOT allow Path::join("/etc/passwd") bypass.
        let double_slash = http_get(addr, &format!("/test-run/{}", secret_file.display())).await;
        assert!(
            double_slash.starts_with("HTTP/1.1 403 Forbidden"),
            "double-slash bypass must be 403, got: {double_slash}"
        );
        assert!(!double_slash.contains("TOP_SECRET"));

        let etc_bypass = http_get(addr, "/test-run//etc/passwd").await;
        assert!(
            etc_bypass.starts_with("HTTP/1.1 403 Forbidden"),
            "double-slash /etc/passwd must be 403, got: {etc_bypass}"
        );

        let dotdot = http_get(addr, "/test-run/../secret.txt").await;
        assert!(
            dotdot.starts_with("HTTP/1.1 403 Forbidden"),
            "resp: {dotdot}"
        );

        let encoded_dotdot = http_get(addr, "/test-run/%2e%2e/secret.txt").await;
        assert!(
            encoded_dotdot.starts_with("HTTP/1.1 403 Forbidden"),
            "resp: {encoded_dotdot}"
        );

        let encoded_slash = http_get(addr, "/test-run/%2fetc%2fpasswd").await;
        assert!(
            encoded_slash.starts_with("HTTP/1.1 403 Forbidden"),
            "resp: {encoded_slash}"
        );

        #[cfg(unix)]
        {
            let link_path = run_dir.join("escape.txt");
            std::os::unix::fs::symlink(&secret_file, &link_path).expect("symlink");
            let sym_resp = http_get(addr, "/test-run/escape.txt").await;
            assert!(
                sym_resp.starts_with("HTTP/1.1 403 Forbidden"),
                "symlink escape must be 403, got: {sym_resp}"
            );
            assert!(!sym_resp.contains("TOP_SECRET"));
        }

        let missing = http_get(addr, "/test-run/does-not-exist.html").await;
        assert!(
            missing.starts_with("HTTP/1.1 404 Not Found"),
            "resp: {missing}"
        );
    }
}
