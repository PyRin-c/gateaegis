//! Command-line diagnostics against a live server and its isolated admin socket.
#![cfg(unix)]

use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn cli(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gateaegis"));
    command
        .current_dir(dir)
        .env("RUST_LOG", "info")
        .env("NO_COLOR", "1");
    command
}

fn output_text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn config(addr: SocketAddr, socket: &str) -> String {
    format!(
        r#"
[admin]
type = "unix_socket"
path = "{socket}"

[limits]
max_connections = 128

[[listeners]]
id = "edge"
protocol = "http"
bind = "{addr}"

[[routes]]
listener = "edge"
host = "health.test"
path_exact = "/healthz"
action = {{ type = "fixed_response", status = 200, body = "current revision" }}
"#
    )
}

fn require_health(addr: SocketAddr, expected: &str) -> io::Result<()> {
    let mut health = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    health.set_read_timeout(Some(Duration::from_secs(2)))?;
    health.write_all(b"GET /healthz HTTP/1.1\r\nHost: health.test\r\nConnection: close\r\n\r\n")?;
    let mut response = String::new();
    health.read_to_string(&mut response)?;
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    let (_, body) = response.split_once("\r\n\r\n").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "health response has no header terminator",
        )
    })?;
    assert_eq!(body, expected);
    Ok(())
}

fn require_reload_422(dir: &Path, reason: &str) -> io::Result<()> {
    // Use a known-good observer config so the CLI can reach the server even if
    // the active path contains malformed TOML.
    let output = cli(dir)
        .args(["reload", "--config", "observer.toml"])
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        output_text(&output).trim(),
        format!(
            "reload FAILED: admin error: admin API returned HTTP 422 (reason={reason}, active_generation=1)"
        )
    );

    let mut stream = UnixStream::connect(dir.join("admin.sock"))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(b"POST /reload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    assert!(response.starts_with("HTTP/1.1 422 "), "{response}");
    let (_, body) = response.split_once("\r\n\r\n").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "admin response has no header terminator",
        )
    })?;
    let body: serde_json::Value = serde_json::from_str(body).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid reload refusal JSON: {err}"),
        )
    })?;
    assert_eq!(
        body,
        serde_json::json!({"error": reason, "active_generation": 1, "published": false})
    );
    Ok(())
}

#[test]
fn reload_diagnostics_and_bind_collision_preserve_live_revision() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let dir = dir.path();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let active = dir.join("active.toml");
    let original = config(addr, "./admin.sock");
    fs::write(&active, &original)?;
    fs::write(dir.join("observer.toml"), &original)?;
    drop(listener);
    let mut server = Running(
        cli(dir)
            .args(["run", "--config", "active.toml"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let status = cli(dir)
            .args(["status", "--config", "observer.toml"])
            .output()?;
        if status.status.success() {
            assert!(output_text(&status).contains("generation=1"));
            break;
        }
        assert!(server.0.try_wait()?.is_none(), "server exited");
        assert!(Instant::now() < deadline, "{}", output_text(&status));
        thread::sleep(Duration::from_millis(25));
    }

    fs::write(
        &active,
        original.replace("max_connections = 128", "max_connections = 129"),
    )?;
    require_reload_422(dir, "restart_required")?;
    require_health(addr, "current revision")?;

    fs::write(&active, format!("{original}\n[fixture_sensitive_marker\n"))?;
    require_reload_422(dir, "config_parse")?;
    require_health(addr, "current revision")?;

    fs::write(
        &active,
        original.replace("current revision", "new revision"),
    )?;
    let reload = cli(dir)
        .args(["reload", "--config", "observer.toml"])
        .output()?;
    assert!(reload.status.success(), "{}", output_text(&reload));
    assert!(output_text(&reload).contains("generation=2"));
    require_health(addr, "new revision")?;

    fs::write(dir.join("collision.toml"), config(addr, "./collision.sock"))?;
    let check = cli(dir)
        .args(["check", "--config", "collision.toml"])
        .output()?;
    assert!(check.status.success(), "{}", output_text(&check));
    let failure = cli(dir)
        .args(["run", "--config", "collision.toml"])
        .output()?;
    assert_eq!(failure.status.code(), Some(1));
    let failure = output_text(&failure);
    assert!(
        failure
            .lines()
            .any(|line| line.contains("failed to start GateAegis listeners")
                && line
                    .split_whitespace()
                    .any(|field| field == r#"reason="address_in_use""#)),
        "{failure}"
    );
    assert!(!failure.contains(&addr.to_string()), "{failure}");
    require_health(addr, "new revision")?;
    let status = cli(dir)
        .args(["status", "--config", "observer.toml"])
        .output()?;
    assert!(status.status.success() && output_text(&status).contains("generation=2"));
    Ok(())
}
