use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};

/// Minimal, zero-dependency HTTP/1.1 `debuginfod` client with local disk caching.
/// Speaks `GET /buildid/<hex>/debuginfo` against `debuginfod-srv` (or any elfutils debuginfod).
pub struct DebuginfodClient {
    base_url: String,
    cache_dir: PathBuf,
    negative_cache: HashSet<String>,
}

impl DebuginfodClient {
    pub fn new(base_url: String, cache_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&cache_dir).with_context(|| {
            format!(
                "failed creating debuginfod cache dir {}",
                cache_dir.display()
            )
        })?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            cache_dir,
            negative_cache: HashSet::new(),
        })
    }

    pub fn fetch_debuginfo(&mut self, build_id: &str) -> Option<PathBuf> {
        let bid = build_id.to_ascii_lowercase();
        if self.negative_cache.contains(&bid) {
            return None;
        }
        let cached = self.cache_dir.join(format!("{bid}.debug"));
        if cached.exists() {
            return Some(cached);
        }

        match self.http_get_debuginfo(&bid, &cached) {
            Ok(true) => Some(cached),
            Ok(false) => {
                self.negative_cache.insert(bid);
                None
            }
            Err(err) => {
                eprintln!("[debuginfod] fetch error for {bid}: {err}");
                self.negative_cache.insert(bid);
                None
            }
        }
    }

    fn http_get_debuginfo(&self, build_id: &str, dest: &PathBuf) -> Result<bool> {
        let stripped = self
            .base_url
            .strip_prefix("http://")
            .unwrap_or(&self.base_url);
        let (host_port, base_path) = match stripped.split_once('/') {
            Some((hp, p)) => (hp, format!("/{}", p.trim_end_matches('/'))),
            None => (stripped, String::new()),
        };

        let mut stream = TcpStream::connect(host_port)
            .with_context(|| format!("connect to debuginfod at {host_port}"))?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;

        let req_path = format!("{base_path}/buildid/{build_id}/debuginfo");
        write!(
            stream,
            "GET {req_path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n"
        )?;
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line)?;
        if status_line.contains(" 404 ") {
            return Ok(false);
        }
        if !status_line.contains(" 200 ") {
            bail!("unexpected debuginfod HTTP status: {}", status_line.trim());
        }

        let mut content_len: Option<usize> = None;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line)?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':')
                && k.eq_ignore_ascii_case("content-length")
            {
                content_len = v.trim().parse().ok();
            }
        }

        let mut buf = match content_len {
            Some(sz) => Vec::with_capacity(sz),
            None => Vec::new(),
        };
        reader.read_to_end(&mut buf)?;

        let tmp = dest.with_extension("debug.tmp");
        fs::write(&tmp, &buf)?;
        fs::rename(&tmp, dest)?;
        Ok(true)
    }
}
