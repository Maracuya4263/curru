use crate::config::{read_secret, EmbeddingCfg, LaunchCfg};
use anyhow::{bail, Context, Result};
use reqwest::blocking::Client;
use serde_json::json;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

pub struct Embedder {
    http: Client,
    url: String,
    model: String,
    key: Option<String>,
    instruction: String,
    /// Present only when `[embedding.launch]` is configured: the server is started on first use and stopped when idle.
    sup: Option<Arc<Supervisor>>,
}

/// Owns the embedding server process in on-demand mode. The model is ~4 GB of RAM while loaded, so it is only kept
/// while someone is using technique search.
struct Supervisor {
    launch: LaunchCfg,
    idle: Duration,
    health_url: String,
    probe: Client,
    child: Mutex<Option<Child>>,
    last_use: Mutex<Instant>,
    inflight: AtomicUsize,
}

/// Counts a request as in flight so the idle reaper never stops the server under it.
struct Inflight<'a>(&'a AtomicUsize);
impl Drop for Inflight<'_> {
    fn drop(&mut self) { self.0.fetch_sub(1, Ordering::SeqCst); }
}

impl Supervisor {
    fn healthy(&self) -> bool {
        self.probe.get(&self.health_url).send().map(|r| r.status().is_success()).unwrap_or(false)
    }
    fn touch(&self) { *self.last_use.lock().unwrap() = Instant::now(); }

    /// Makes sure a server answers `/health`, starting one if needed. The `child` lock is held while the model loads, so
    /// concurrent callers wait for the same start instead of launching a second copy.
    fn ensure_running(&self) -> Result<()> {
        let mut g = self.child.lock().unwrap();
        if let Some(c) = g.as_mut() {
            match c.try_wait() {
                Ok(None) => { self.touch(); return Ok(()); }
                _ => { *g = None; }
            }
        }
        // Someone else's server is already up (the old way of running Curru, or an orphan): use it, but it is not ours to stop.
        if self.healthy() { self.touch(); return Ok(()); }
        let mut cmd = Command::new(&self.launch.program);
        cmd.args(&self.launch.args).envs(&self.launch.env).stdin(Stdio::null());
        match &self.launch.log_file {
            Some(p) => {
                let f = std::fs::OpenOptions::new().create(true).append(true).open(p).with_context(|| format!("cannot open the log file {p}"))?;
                cmd.stdout(Stdio::from(f.try_clone()?)).stderr(Stdio::from(f));
            }
            None => { cmd.stdout(Stdio::null()).stderr(Stdio::null()); }
        }
        let child = cmd.spawn().with_context(|| format!("cannot start the embedding server `{}`", self.launch.program))?;
        *g = Some(child);
        let t0 = Instant::now();
        let limit = Duration::from_secs(self.launch.ready_secs);
        loop {
            if self.healthy() { self.touch(); return Ok(()); }
            if let Some(c) = g.as_mut() {
                if let Ok(Some(st)) = c.try_wait() { *g = None; bail!("the embedding server exited while starting ({st})"); }
            }
            if t0.elapsed() > limit {
                if let Some(mut c) = g.take() { let _ = c.kill(); let _ = c.wait(); }
                bail!("the embedding server was not ready after {}s", self.launch.ready_secs);
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    fn stop_if_idle(&self) {
        if self.inflight.load(Ordering::SeqCst) > 0 { return; }
        let mut g = self.child.lock().unwrap();
        if g.is_none() { return; }
        // Re-checked under the lock: a request that arrived meanwhile has already counted itself in.
        if self.inflight.load(Ordering::SeqCst) > 0 || self.last_use.lock().unwrap().elapsed() < self.idle { return; }
        if let Some(mut c) = g.take() {
            let _ = c.kill();
            let _ = c.wait();
            eprintln!("[curru] embedding server stopped after {}s without use (RAM freed)", self.idle.as_secs());
        }
    }

    fn shutdown(&self) {
        if let Some(mut c) = self.child.lock().unwrap().take() { let _ = c.kill(); let _ = c.wait(); }
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) { self.shutdown(); }
}

impl Embedder {
    pub fn new(c: &EmbeddingCfg) -> Result<Self> {
        let base = c.url.trim_end_matches('/');
        let url = if base.ends_with("/v1") { format!("{base}/embeddings") } else { format!("{base}/v1/embeddings") };
        let sup = match &c.launch {
            None => None,
            Some(l) => {
                let health_url = format!("{}/health", base.trim_end_matches("/v1"));
                let s = Arc::new(Supervisor {
                    launch: l.clone(),
                    idle: Duration::from_secs(c.idle_secs),
                    health_url,
                    probe: Client::builder().timeout(Duration::from_secs(2)).build()?,
                    child: Mutex::new(None),
                    last_use: Mutex::new(Instant::now()),
                    inflight: AtomicUsize::new(0),
                });
                // The reaper holds only a weak reference, so it ends when the Embedder is dropped.
                let weak: Weak<Supervisor> = Arc::downgrade(&s);
                let tick = Duration::from_secs((c.idle_secs / 2).clamp(1, 5));
                std::thread::spawn(move || loop {
                    std::thread::sleep(tick);
                    match weak.upgrade() { Some(s) => s.stop_if_idle(), None => break }
                });
                Some(s)
            }
        };
        Ok(Self { http: Client::builder().timeout(Duration::from_secs(120)).build()?, url, model: c.model.clone(), key: read_secret(&c.api_key_file)?, instruction: c.instruction.clone(), sup })
    }

    /// True when Curru starts and stops the embedding server by itself.
    pub fn bajo_demanda(&self) -> bool { self.sup.is_some() }

    /// "externo" (managed by someone else), or in on-demand mode "apagado", "cargando" or "encendido". Never starts the server,
    /// and never waits for a start in progress, so it is safe for the health endpoint the interface polls.
    pub fn estado(&self) -> &'static str {
        match &self.sup {
            None => "externo",
            Some(s) => match s.child.try_lock() {
                Err(_) => "cargando",
                Ok(g) => if g.is_some() || s.healthy() { "encendido" } else { "apagado" },
            },
        }
    }

    /// Starts the server (if on demand) without embedding anything, for when the analyst focuses the search box.
    pub fn encender(&self) {
        if let Some(s) = &self.sup { let _ = s.ensure_running(); }
    }

    /// Stops the server if Curru started it. Called on clean shutdown.
    pub fn shutdown(&self) {
        if let Some(s) = &self.sup { s.shutdown(); }
    }

    /// Embeds one query with the instruction prefix the model was fine-tuned with, and returns a unit vector.
    pub fn embed(&self, text: &str) -> Result<Vec<f32>> {
        let _guard = match &self.sup {
            Some(s) => {
                s.inflight.fetch_add(1, Ordering::SeqCst);
                let g = Inflight(&s.inflight);
                s.ensure_running()?;
                Some(g)
            }
            None => None,
        };
        let body = json!({ "input": format!("{}{}", self.instruction, text), "model": self.model });
        let mut req = self.http.post(&self.url).json(&body);
        if let Some(k) = &self.key { req = req.bearer_auth(k); }
        let resp = req.send().with_context(|| format!("cannot reach the embedding server at {}", self.url))?;
        if !resp.status().is_success() { bail!("the embedding server answered HTTP {}", resp.status()); }
        let v: serde_json::Value = resp.json()?;
        let mut vec: Vec<f32> = v["data"][0]["embedding"].as_array().context("the embedding response has no vector")?.iter().filter_map(|x| x.as_f64().map(|f| f as f32)).collect();
        let norm = vec.iter().map(|x| x * x).sum::<f32>().sqrt();
        if vec.is_empty() || norm == 0.0 { bail!("empty embedding"); }
        vec.iter_mut().for_each(|x| *x /= norm);
        if let Some(s) = &self.sup { s.touch(); }
        Ok(vec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in for llama-server: answers `/health` and `/v1/embeddings` on the port given as argument.
    const MOCK: &str = r#"
import http.server, json, sys
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200 if self.path == '/health' else 404); self.end_headers(); self.wfile.write(b'ok')
    def do_POST(self):
        n = int(self.headers.get('content-length', 0)); self.rfile.read(n)
        b = json.dumps({"data": [{"embedding": [3.0, 4.0]}]}).encode()
        self.send_response(200); self.send_header('content-type', 'application/json'); self.end_headers(); self.wfile.write(b)
http.server.HTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
"#;

    fn free_port() -> u16 { std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port() }

    fn cfg(port: u16, idle: u64) -> EmbeddingCfg {
        EmbeddingCfg {
            url: format!("http://127.0.0.1:{port}"), model: "t".into(), api_key_file: None, instruction: String::new(),
            launch: Some(LaunchCfg { program: "python3".into(), args: vec!["-c".into(), MOCK.into(), port.to_string()], env: Default::default(), ready_secs: 20, log_file: None }),
            idle_secs: idle,
        }
    }

    #[test]
    fn starts_on_first_use_stops_when_idle_and_restarts() {
        let e = Embedder::new(&cfg(free_port(), 2)).unwrap();
        assert!(e.bajo_demanda());
        assert_eq!(e.estado(), "apagado", "must not start just by being created or asked its state");
        let v = e.embed("hola").unwrap();
        assert!((v[0] - 0.6).abs() < 1e-6 && (v[1] - 0.8).abs() < 1e-6, "the vector is normalised");
        assert_eq!(e.estado(), "encendido");
        std::thread::sleep(Duration::from_secs(5));
        assert_eq!(e.estado(), "apagado", "idle for longer than idle_secs: the server must have been stopped");
        e.embed("otra vez").unwrap();
        assert_eq!(e.estado(), "encendido", "a new request starts it again");
        e.shutdown();
        assert_eq!(e.estado(), "apagado");
    }

    #[test]
    fn does_not_stop_a_server_it_did_not_start() {
        let port = free_port();
        let mut other = Command::new("python3").args(["-c", MOCK, &port.to_string()]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        for _ in 0..50 { if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() { break; } std::thread::sleep(Duration::from_millis(100)); }
        let e = Embedder::new(&cfg(port, 2)).unwrap();
        e.embed("hola").unwrap();
        std::thread::sleep(Duration::from_secs(5));
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok(), "an external server must stay up");
        let _ = other.kill();
        let _ = other.wait();
    }

    #[test]
    fn without_launch_it_behaves_as_before() {
        let mut c = cfg(free_port(), 2);
        c.launch = None;
        let e = Embedder::new(&c).unwrap();
        assert!(!e.bajo_demanda());
        assert_eq!(e.estado(), "externo");
        assert!(e.embed("x").is_err(), "nothing is listening and Curru must not start anything by itself");
    }
}
