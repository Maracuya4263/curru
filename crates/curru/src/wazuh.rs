//! Reads findings from the Wazuh 5.x indexer (read-only user) and normalizes them. Field paths were verified against a real Wazuh 5.0.0-rc2 deployment.
use crate::config::{read_secret, WazuhCfg};
use anyhow::{bail, Context, Result};
use curru_core::Alert;
use regex::Regex;
use reqwest::blocking::Client;
use serde_json::{json, Value};
use std::time::Duration;

fn get<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    if let Some(x) = v.get(path) { return Some(x); } // flat keys with dots (for example "@timestamp")
    let mut cur = v;
    for k in path.split('.') { cur = cur.get(k)?; }
    Some(cur)
}
fn first<'a>(v: &'a Value, paths: &[&str]) -> Option<&'a Value> {
    paths.iter().filter_map(|p| get(v, p)).find(|x| !x.is_null() && x.as_str() != Some("") && x.as_array().map(|a| !a.is_empty()) != Some(false))
}
fn text(v: Option<&Value>) -> String {
    match v { Some(Value::String(s)) => s.clone(), Some(Value::Array(a)) => a.first().and_then(|x| x.as_str()).unwrap_or("").to_string(), Some(x) if !x.is_null() => x.to_string(), _ => String::new() }
}
fn strings(v: Option<&Value>) -> Vec<String> {
    match v { Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(|s| s.trim().to_string())).filter(|s| !s.is_empty()).collect(), Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_string()], _ => vec![] }
}

/// Wazuh 5 severity labels on the 0-15 scale of the 4.x rules, so one urgency score works for both.
fn level(label: &str) -> u8 {
    match label.to_lowercase().as_str() { "informational" => 2, "low" => 4, "medium" => 7, "high" => 11, "critical" => 14, n => n.parse::<f64>().map(|x| x as u8).unwrap_or(0) }
}

/// Urgency 0-100 from the rule level (CVSS is not used yet).
pub fn score(level: u8) -> f64 { (level.min(15) as f64 / 15.0 * 1000.0).round() / 10.0 }

/// A raw finding -> a normalized alert. `None` when it has neither a rule nor a description.
pub fn normalize(doc: &Value, id_fallback: &str, min_level: u8) -> Option<Alert> {
    let title = text(first(doc, &["wazuh.rule.title", "rule.description", "rule.name", "message"]));
    let rule_id = first(doc, &["wazuh.rule.id", "rule.id"]);
    if title.trim().is_empty() && rule_id.is_none() { return None; }
    let lvl = level(&text(first(doc, &["wazuh.rule.level", "rule.level", "event.severity"])));
    if lvl < min_level { return None; }
    let re_tech = Regex::new(r"^T\d{4}(\.\d{3})?$").unwrap();
    let re_tac = Regex::new(r"(?i)^TA\d{4}$").unwrap();
    let technique = strings(first(doc, &["wazuh.rule.mitre.technique.id", "rule.mitre.id", "threat.technique.id"])).into_iter().map(|t| t.to_uppercase()).find(|t| re_tech.is_match(t));
    let mut tactics: Vec<String> = strings(first(doc, &["wazuh.rule.mitre.tactic.id", "rule.mitre.tactic", "threat.tactic.id"])).into_iter().filter(|t| re_tac.is_match(t)).map(|t| t.to_uppercase()).collect();
    tactics.sort();
    tactics.dedup();
    let nonempty = |s: String| if s.is_empty() { None } else { Some(s) };
    Some(Alert {
        // same precedence as the reference: the finding's own `id` field, then the index document `_id`, then identifiers carried inside the finding
        id: nonempty(text(get(doc, "id"))).or_else(|| nonempty(id_fallback.to_string())).or_else(|| nonempty(text(first(doc, &["event.doc_id", "wazuh.event.id", "event.id"])))).unwrap_or_default(),
        timestamp: nonempty(text(first(doc, &["event.start", "timestamp", "@timestamp"]))).unwrap_or_default(),
        ip: nonempty(text(first(doc, &["source.ip", "data.srcip"]))),
        user: nonempty(text(first(doc, &["user.name", "data.srcuser", "data.dstuser"]))),
        action: nonempty(text(first(doc, &["event.action"]))),
        tactics,
        technique,
        score: score(lvl),
        agent: nonempty(text(first(doc, &["wazuh.agent.name", "agent.name", "host.name"]))),
    })
}

pub fn fetch(c: &WazuhCfg) -> Result<Vec<Alert>> {
    let mut b = Client::builder().timeout(Duration::from_secs(30));
    if let Some(ca) = &c.ca_file {
        b = b.add_root_certificate(reqwest::Certificate::from_pem(&std::fs::read(ca).with_context(|| format!("cannot read the CA file {ca}"))?)?);
    }
    if let Some(r) = &c.resolve {
        let (host, addr) = r.split_once('=').context("`resolve` must look like host=ip:port")?;
        b = b.resolve(host, addr.parse().context("`resolve` has an invalid address")?);
    }
    let http = b.build()?;
    let password = read_secret(&Some(c.password_file.clone()))?.unwrap_or_default();
    let mut out: Vec<Alert> = vec![];
    let mut after: Option<Value> = None;
    loop {
        let mut body = json!({ "size": 200, "query": { "match_all": {} }, "sort": [{ "@timestamp": "asc" }, { "_doc": "asc" }] });
        if let Some(a) = &after { body["search_after"] = a.clone(); }
        let resp = http.post(format!("{}/{}/_search", c.url.trim_end_matches('/'), c.index)).basic_auth(&c.user, Some(&password)).json(&body).send().map_err(|e| anyhow::anyhow!("cannot reach the Wazuh indexer ({})", if e.is_connect() { "connection refused" } else if e.is_timeout() { "timeout" } else { "TLS or network error" }))?;
        match resp.status().as_u16() { 200 => {}, 401 | 403 => bail!("the indexer rejected the credentials (HTTP {})", resp.status()), s => bail!("the indexer answered HTTP {s}") }
        let v: Value = resp.json()?;
        let hits = v["hits"]["hits"].as_array().cloned().unwrap_or_default();
        if hits.is_empty() { break; }
        for h in &hits {
            if let Some(a) = normalize(&h["_source"], h["_id"].as_str().unwrap_or(""), c.min_level) { out.push(a); }
        }
        if hits.len() < 200 { break; }
        after = hits.last().and_then(|h| h.get("sort")).cloned();
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding() -> Value {
        json!({
            "@timestamp": "2026-11-27T23:12:29.112Z",
            "event": { "start": "2026-11-27T23:12:25.000Z", "action": "sudo", "doc_id": "EVENT-DOC", "outcome": "success" },
            "user": { "name": "ana", "effective": { "name": "root" } },
            "source": { "ip": "203.0.113.5" },
            "wazuh": { "agent": { "name": "host-1" }, "rule": { "level": "low", "title": "Sudo command executed - ana",
                "mitre": { "technique": { "id": ["T1548"] }, "tactic": { "id": ["TA0004"] } } } }
        })
    }

    #[test]
    fn normalizes_a_wazuh5_finding_like_the_reference() {
        let a = normalize(&finding(), "INDEX-DOC-ID", 0).unwrap();
        assert_eq!(a.id, "INDEX-DOC-ID");                       // the index _id wins over event.doc_id
        assert_eq!(a.timestamp, "2026-11-27T23:12:25.000Z");   // when it happened, not when it was processed
        assert_eq!((a.ip.as_deref(), a.user.as_deref(), a.action.as_deref(), a.agent.as_deref()), (Some("203.0.113.5"), Some("ana"), Some("sudo"), Some("host-1")));
        assert_eq!((a.technique.as_deref(), a.tactics.as_slice()), (Some("T1548"), ["TA0004".to_string()].as_slice()));
        assert_eq!(a.score, 26.7);                               // "low" = 4 of 15
    }

    #[test]
    fn drops_findings_without_a_rule_or_below_the_minimum_level() {
        assert!(normalize(&json!({ "wazuh": { "agent": { "name": "x" } } }), "id", 0).is_none());
        assert!(normalize(&finding(), "id", 7).is_none());
    }
}
