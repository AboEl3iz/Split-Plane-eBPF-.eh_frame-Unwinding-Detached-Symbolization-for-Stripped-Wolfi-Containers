use std::env;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

fn is_valid_hex_build_id(s: &str) -> bool {
    let len = s.len();
    (8..=128).contains(&len) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()
}

fn handle_client(mut stream: TcpStream, store_dir: &Path) -> io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }

    // Drain remaining request headers
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    if method != "GET" && method != "HEAD" {
        return write_response(&mut stream, "405 Method Not Allowed", "text/plain", b"method not allowed\n");
    }

    if path == "/health" {
        return write_response(&mut stream, "200 OK", "text/plain", b"ok\n");
    }

    // debuginfod protocol: GET /buildid/<HEX>/debuginfo
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if segments.len() == 3 && segments[0] == "buildid" && segments[2] == "debuginfo" {
        let build_id = segments[1].to_ascii_lowercase();
        if !is_valid_hex_build_id(&build_id) {
            return write_response(&mut stream, "400 Bad Request", "text/plain", b"invalid build-id\n");
        }

        let target = store_dir.join(&build_id).join("debuginfo");
        match File::open(&target) {
            Ok(mut file) => {
                let len = file.metadata()?.len();
                eprintln!("[debuginfod-srv] 200 GET {path} ({len} bytes)");
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                )?;
                if method == "GET" {
                    io::copy(&mut file, &mut stream)?;
                }
                return stream.flush();
            }
            Err(_) => {
                eprintln!("[debuginfod-srv] 404 GET {path}");
                return write_response(&mut stream, "404 Not Found", "text/plain", b"debuginfo not found\n");
            }
        }
    }

    write_response(&mut stream, "404 Not Found", "text/plain", b"not found\n")
}

fn main() -> io::Result<()> {
    let args: Vec<String> = env::args().collect();
    let mut bind_addr = String::from("127.0.0.1:8002");
    let mut store_dir = PathBuf::from("symbol-store");

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" if i + 1 < args.len() => {
                bind_addr = args[i + 1].clone();
                i += 2;
            }
            "--store" if i + 1 < args.len() => {
                store_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            _ => i += 1,
        }
    }

    let store_dir = Arc::new(store_dir);
    let listener = TcpListener::bind(&bind_addr)?;
    eprintln!(
        "[debuginfod-srv] listening on http://{bind_addr} (store: {})",
        store_dir.display()
    );

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let dir = Arc::clone(&store_dir);
                thread::spawn(move || {
                    if let Err(err) = handle_client(stream, &dir) {
                        eprintln!("[debuginfod-srv] client error: {err}");
                    }
                });
            }
            Err(err) => eprintln!("[debuginfod-srv] accept error: {err}"),
        }
    }
    Ok(())
}
