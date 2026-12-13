//! Minimal HTTP/1.1 keep-alive client that classifies every way a request can end while
//! the proxy in front of it is being restarted.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_HEAD_BYTES: usize = 64 * 1024;

/// One request to send.
pub struct Request<'a> {
    pub method: &'static str,
    pub path: String,
    pub bearer: Option<&'a str>,
    pub body: &'a [u8],
    /// Advertise this `content-length` but send no body (exercises the 413 fast path).
    pub declared_length: Option<usize>,
}

/// How a request ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Response {
        status: u16,
        keep_alive: bool,
    },
    /// Nothing accepted the connection: nothing is listening (between generations), or the
    /// listener closed while the connection still sat in its accept queue and the kernel
    /// reset it. Either way the server never saw the request.
    Refused,
    /// A reused keep-alive connection was closed before any response byte arrived. The
    /// server never read the request, so it is safe to retry (RFC 9110 section 9.2.2).
    StaleKeepAlive,
    /// A fresh connection closed without any response.
    NoResponse,
    /// The response started but ended early.
    Truncated,
    Timeout,
    Io(String),
}

/// Opens a TCP connection, mapping failures to an [`Outcome`].
pub async fn connect(addr: SocketAddr, timeout: Duration) -> Result<TcpStream, Outcome> {
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            Ok(stream)
        }
        Ok(Err(err))
            if matches!(
                err.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
            ) =>
        {
            Err(Outcome::Refused)
        }
        Ok(Err(err)) => Err(Outcome::Io(format!("connect: {err}"))),
        Err(_) => Err(Outcome::Timeout),
    }
}

/// A keep-alive connection attributed to one proxy generation.
pub struct Conn {
    stream: TcpStream,
    pub generation: u32,
    used: bool,
    buf: Vec<u8>,
}

impl Conn {
    pub fn new(stream: TcpStream, generation: u32) -> Self {
        Self {
            stream,
            generation,
            used: false,
            buf: Vec::with_capacity(8192),
        }
    }

    /// Sends `req` and reads the full response within `timeout`.
    pub async fn send(&mut self, req: &Request<'_>, timeout: Duration) -> Outcome {
        let reused = self.used;
        self.used = true;
        match tokio::time::timeout(timeout, self.exchange(req, reused)).await {
            Ok(outcome) => outcome,
            Err(_) => Outcome::Timeout,
        }
    }

    async fn exchange(&mut self, req: &Request<'_>, reused: bool) -> Outcome {
        let mut head = format!("{} {} HTTP/1.1\r\nhost: soak\r\n", req.method, req.path);
        if let Some(token) = req.bearer {
            head.push_str("authorization: Bearer ");
            head.push_str(token);
            head.push_str("\r\n");
        }
        let length = req.declared_length.unwrap_or(req.body.len());
        if length > 0 || req.method == "POST" {
            head.push_str(&format!("content-length: {length}\r\n"));
        }
        head.push_str("\r\n");

        let mut write_failed = self.stream.write_all(head.as_bytes()).await.is_err();
        if !write_failed && !req.body.is_empty() {
            write_failed = self.stream.write_all(req.body).await.is_err();
        }
        // Even after a failed write the server may already have answered (for example an
        // early 413), so always try to read a response.
        let outcome = self.read_response(reused).await;
        if write_failed && matches!(outcome, Outcome::Io(_)) {
            return if reused {
                Outcome::StaleKeepAlive
            } else {
                Outcome::NoResponse
            };
        }
        outcome
    }

    async fn read_response(&mut self, reused: bool) -> Outcome {
        self.buf.clear();
        let head_end = loop {
            if let Some(pos) = find(&self.buf, b"\r\n\r\n") {
                break pos;
            }
            if self.buf.len() > MAX_HEAD_BYTES {
                return Outcome::Io(String::from("response head too large"));
            }
            match self.fill().await {
                Ok(0) => return self.closed_early(reused),
                Ok(_) => {}
                Err(err) if self.buf.is_empty() && is_reset(&err) => {
                    return self.closed_early(reused);
                }
                Err(err) => return Outcome::Io(format!("read head: {err}")),
            }
        };

        let head = String::from_utf8_lossy(&self.buf[..head_end]).to_string();
        self.buf.drain(..head_end + 4);
        let mut lines = head.split("\r\n");
        let Some(status) = lines
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
        else {
            return Outcome::Io(format!("bad status line in {head:?}"));
        };

        let mut content_length = None;
        let mut chunked = false;
        let mut close = false;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match name.trim().to_ascii_lowercase().as_str() {
                "content-length" => content_length = value.parse::<usize>().ok(),
                "transfer-encoding" => chunked = value.to_ascii_lowercase().contains("chunked"),
                "connection" => close = value.eq_ignore_ascii_case("close"),
                _ => {}
            }
        }

        let body = if chunked {
            self.read_chunked().await
        } else if let Some(len) = content_length {
            self.read_exact_len(len).await
        } else {
            close = true;
            self.read_to_eof().await
        };
        match body {
            Ok(true) => Outcome::Response {
                status,
                keep_alive: !close,
            },
            Ok(false) => Outcome::Truncated,
            Err(err) => Outcome::Io(format!("read body: {err}")),
        }
    }

    fn closed_early(&self, reused: bool) -> Outcome {
        if !self.buf.is_empty() {
            Outcome::Truncated
        } else if reused {
            Outcome::StaleKeepAlive
        } else {
            Outcome::NoResponse
        }
    }

    async fn fill(&mut self) -> io::Result<usize> {
        let mut tmp = [0u8; 16 * 1024];
        let n = self.stream.read(&mut tmp).await?;
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(n)
    }

    /// Consumes exactly `len` body bytes; `Ok(false)` if the connection ended first.
    async fn read_exact_len(&mut self, mut len: usize) -> io::Result<bool> {
        loop {
            let take = len.min(self.buf.len());
            self.buf.drain(..take);
            len -= take;
            if len == 0 {
                return Ok(true);
            }
            if self.fill().await? == 0 {
                return Ok(false);
            }
        }
    }

    async fn read_line(&mut self) -> io::Result<Option<String>> {
        loop {
            if let Some(pos) = find(&self.buf, b"\r\n") {
                let line = String::from_utf8_lossy(&self.buf[..pos]).to_string();
                self.buf.drain(..pos + 2);
                return Ok(Some(line));
            }
            if self.buf.len() > MAX_HEAD_BYTES || self.fill().await? == 0 {
                return Ok(None);
            }
        }
    }

    async fn read_chunked(&mut self) -> io::Result<bool> {
        loop {
            let Some(size_line) = self.read_line().await? else {
                return Ok(false);
            };
            let hex = size_line.split(';').next().unwrap_or("").trim();
            let Ok(size) = usize::from_str_radix(hex, 16) else {
                return Ok(false);
            };
            if size == 0 {
                loop {
                    match self.read_line().await? {
                        Some(trailer) if trailer.is_empty() => return Ok(true),
                        Some(_) => {}
                        None => return Ok(false),
                    }
                }
            }
            if !self.read_exact_len(size + 2).await? {
                return Ok(false);
            }
        }
    }

    async fn read_to_eof(&mut self) -> io::Result<bool> {
        while self.fill().await? > 0 {
            self.buf.clear();
        }
        Ok(true)
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn is_reset(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
    )
}
