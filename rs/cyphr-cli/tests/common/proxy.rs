//! A forwarding HTTP proxy in front of a real `cyphr-server`, for tests that
//! must see what a command sent (`log`), answer in the server's place for
//! one request (`intercept`), change what the server said (`rewrite`), or
//! stand at one address while the server behind it changes (`point_at`).
//!
//! One request per connection (`Connection: close` both ways), so a hook
//! sees whole requests and responses and never a stream.
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

pub struct Req {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

type Intercept = Box<dyn Fn(&Req) -> Option<Resp> + Send + Sync>;
type Rewrite = Box<dyn Fn(&Req, Resp) -> Resp + Send + Sync>;

#[derive(Default)]
struct Inner {
    upstream: Mutex<String>,
    log: Mutex<Vec<String>>,
    intercept: Mutex<Option<Intercept>>,
    rewrite: Mutex<Option<Rewrite>>,
}

pub struct Proxy {
    pub url: String,
    inner: Arc<Inner>,
}

impl Proxy {
    /// A proxy at a fresh loopback address forwarding to `upstream`
    /// (`http://host:port`).
    pub fn to(upstream: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the proxy");
        let url = format!("http://{}", listener.local_addr().expect("proxy addr"));
        let inner = Arc::new(Inner::default());
        *inner.upstream.lock().expect("upstream") = upstream.to_owned();
        let shared = Arc::clone(&inner);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let shared = Arc::clone(&shared);
                std::thread::spawn(move || {
                    let _ = serve(conn, &shared);
                });
            }
        });
        Self { url, inner }
    }

    /// Forward later requests to `upstream`.
    pub fn point_at(&self, upstream: &str) {
        *self.inner.upstream.lock().expect("upstream") = upstream.to_owned();
    }

    /// `METHOD target` of every request so far, in arrival order.
    pub fn log(&self) -> Vec<String> {
        self.inner.log.lock().expect("log").clone()
    }

    /// Answer a request with `f`'s response instead of forwarding it, when
    /// it returns one.
    pub fn intercept(&self, f: impl Fn(&Req) -> Option<Resp> + Send + Sync + 'static) {
        *self.inner.intercept.lock().expect("intercept") = Some(Box::new(f));
    }

    /// Replace each forwarded response with `f`'s.
    pub fn rewrite(&self, f: impl Fn(&Req, Resp) -> Resp + Send + Sync + 'static) {
        *self.inner.rewrite.lock().expect("rewrite") = Some(Box::new(f));
    }
}

fn read_head(r: &mut impl BufRead) -> std::io::Result<(String, Vec<(String, String)>)> {
    let mut first = String::new();
    r.read_line(&mut first)?;
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        if r.read_line(&mut line)? == 0 || line.trim_end().is_empty() {
            return Ok((first.trim_end().to_owned(), headers));
        }
        if let Some((k, v)) = line.trim_end().split_once(':') {
            headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn dechunk(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = raw;
    while let Some(eol) = rest.windows(2).position(|w| w == b"\r\n") {
        let size =
            usize::from_str_radix(String::from_utf8_lossy(&rest[..eol]).trim(), 16).unwrap_or(0);
        rest = &rest[eol + 2..];
        if size == 0 || rest.len() < size {
            break;
        }
        out.extend_from_slice(&rest[..size]);
        rest = rest.get(size + 2..).unwrap_or_default();
    }
    out
}

fn forward(req: &Req, upstream: &str) -> std::io::Result<Resp> {
    let addr = upstream.trim_start_matches("http://");
    let mut conn = TcpStream::connect(addr)?;
    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n",
        req.method, req.target
    );
    for (k, v) in &req.headers {
        let k = k.to_ascii_lowercase();
        if !matches!(
            k.as_str(),
            "host" | "connection" | "content-length" | "accept-encoding"
        ) {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    head.push_str(&format!("content-length: {}\r\n\r\n", req.body.len()));
    conn.write_all(head.as_bytes())?;
    conn.write_all(&req.body)?;
    let mut reader = BufReader::new(conn);
    let (status_line, headers) = read_head(&mut reader)?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(502);
    let mut raw = Vec::new();
    reader.read_to_end(&mut raw)?;
    let body = if header(&headers, "transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        dechunk(&raw)
    } else {
        raw
    };
    Ok(Resp {
        status,
        headers,
        body,
    })
}

fn serve(conn: TcpStream, shared: &Inner) -> std::io::Result<()> {
    let mut reader = BufReader::new(conn.try_clone()?);
    let (line, headers) = read_head(&mut reader)?;
    let mut parts = line.split_whitespace();
    let (method, target) = (
        parts.next().unwrap_or_default().to_owned(),
        parts.next().unwrap_or_default().to_owned(),
    );
    let len = header(&headers, "content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    let req = Req {
        method,
        target,
        headers,
        body,
    };
    shared
        .log
        .lock()
        .expect("log")
        .push(format!("{} {}", req.method, req.target));

    let answer = shared
        .intercept
        .lock()
        .expect("intercept")
        .as_ref()
        .and_then(|f| f(&req));
    let resp = match answer {
        Some(r) => r,
        None => {
            let upstream = shared.upstream.lock().expect("upstream").clone();
            let r = forward(&req, &upstream)?;
            match shared.rewrite.lock().expect("rewrite").as_ref() {
                Some(f) => f(&req, r),
                None => r,
            }
        },
    };
    let mut out = format!("HTTP/1.1 {} X\r\nConnection: close\r\n", resp.status);
    for (k, v) in &resp.headers {
        let lower = k.to_ascii_lowercase();
        if !matches!(
            lower.as_str(),
            "content-length" | "transfer-encoding" | "connection"
        ) {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    out.push_str(&format!("content-length: {}\r\n\r\n", resp.body.len()));
    let mut conn = conn;
    conn.write_all(out.as_bytes())?;
    conn.write_all(&resp.body)?;
    conn.flush()
}
