mod config;
mod embed;
mod llm;
mod qdrant;
mod setup;
mod wazuh;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "curru", version, about = "SOC triage assistant: ATT&CK technique search, incident correlation and an optional LLM.")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Interactive setup: asks for what is missing and tests each connection.
    Setup,
    /// Checks every configured connection.
    Check,
    /// Finds the ATT&CK techniques that match a description.
    Search { text: String, #[arg(short, long, default_value_t = 10)] k: usize, #[arg(long)] json: bool },
    /// Like `search`, plus a written explanation (LLM if configured, a template otherwise).
    Ask { text: String },
    /// Reads Wazuh findings and groups them into incidents.
    Incidents { #[arg(long)] json: bool, #[arg(short, long, default_value_t = 20)] top: usize },
}

fn search(c: &config::Config, text: &str, k: usize) -> Result<Vec<qdrant::Hit>> {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    anyhow::ensure!(!text.is_empty(), "empty query");
    let v = embed::Embedder::new(&c.embedding)?.embed(&text.chars().take(2000).collect::<String>())?;
    qdrant::Qdrant::new(&c.qdrant)?.search(&v, k)
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Setup => setup::run(),
        Cmd::Check => {
            let c = config::load()?;
            let mark = |ok: bool| if ok { "✓" } else { "✗" };
            let e = embed::Embedder::new(&c.embedding).and_then(|e| e.embed("prueba")).map(|v| format!("{} dimensiones", v.len()));
            println!("{} embeddings  {}", mark(e.is_ok()), e.unwrap_or_else(|e| format!("{e:#}")));
            let q = qdrant::Qdrant::new(&c.qdrant).and_then(|q| q.count()).map(|n| format!("{n} técnicas"));
            println!("{} qdrant      {}", mark(q.is_ok()), q.unwrap_or_else(|e| format!("{e:#}")));
            match &c.wazuh { Some(w) => { let r = wazuh::fetch(w).map(|a| format!("{} hallazgos", a.len())); println!("{} wazuh       {}", mark(r.is_ok()), r.unwrap_or_else(|e| format!("{e:#}"))); } None => println!("- wazuh       no configurado (opcional)") }
            match &c.llm { Some(l) => { let r = llm::chat(l, "Responde solo: listo", "ok", 600).map(|_| format!("{} / {}", l.name, l.model)); println!("{} llm         {}", mark(r.is_ok()), r.unwrap_or_else(|e| format!("{e:#}"))); } None => println!("- llm         no configurado (opcional: sin él, las respuestas son un resumen automático)") }
            Ok(())
        }
        Cmd::Search { text, k, json } => {
            let hits = search(&config::load()?, &text, k)?;
            if json { println!("{}", serde_json::to_string_pretty(&hits)?); return Ok(()); }
            let best = hits.first().map(|h| h.score).unwrap_or(1.0);
            for h in &hits { println!("{:>2}  {:<10} {:<8} {:<42} {}", h.rank, h.id, qdrant::confidence(h.score, best), h.name.chars().take(42).collect::<String>(), h.tactics.join(", ")); }
            Ok(())
        }
        Cmd::Ask { text } => {
            let c = config::load()?;
            let hits = search(&c, &text, 10)?;
            let out = match &c.llm { Some(l) => llm::answer(l, &text, &hits).unwrap_or_else(|e| format!("{}\n(sin modelo de lenguaje: {e:#})", llm::summary(&hits))), None => llm::summary(&hits) };
            println!("{out}");
            Ok(())
        }
        Cmd::Incidents { json, top } => {
            let c = config::load()?;
            let w = c.wazuh.as_ref().context("Wazuh is not configured (run `curru setup`)")?;
            let alerts = wazuh::fetch(w)?;
            let incidents = curru_core::correlate(&alerts, &curru_core::Config::default());
            if json { println!("{}", serde_json::to_string_pretty(&incidents)?); return Ok(()); }
            println!("{} hallazgos -> {} incidentes", alerts.len(), incidents.len());
            for i in incidents.iter().take(top) { println!("{:>6.1}  {:<8} {:<10} {:>4} hallazgos  {}", i.risk, format!("{:?}", i.level), i.id, i.findings.len(), i.tactics_in_order.join(" > ")); }
            Ok(())
        }
    }
}
