//! Reads detections from an Elastic/Elastic Security alerts index and normalizes them with the same generic ECS parser used for Wazuh
//! (`wazuh::to_doc`): Elastic Security alert documents already carry `@timestamp`, `source.ip`, `user.name`, `event.action`,
//! `threat.technique.id`/`threat.tactic.id` (when the rule has a MITRE ATT&CK mapping) and, as the Elastic-specific fields,
//! `kibana.alert.rule.name`, `kibana.alert.rule.uuid`, `kibana.alert.severity` (low/medium/high/critical, same labels `wazuh.rs` expects) and `kibana.alert.uuid`.
use crate::config::{read_secret, ElasticCfg};
use crate::wazuh::{to_doc, Batch};
use anyhow::{bail, Context, Result};
use reqwest::blocking::Client;
use serde_json::{json, Value};
use std::time::Duration;

/// Re-read this much before the last point: the index can publish a document a little after a newer one.
const OVERLAP_MINUTES: i64 = 10;

pub fn fetch_docs(c: &ElasticCfg, since: Option<&str>) -> Result<Batch> { fetch_raw(c, since) }

/// The HTTP client (CA, name resolution) and the request builder with the credentials, shared by the search and the count.
fn client(c: &ElasticCfg) -> Result<Client> {
    let mut b = Client::builder().timeout(Duration::from_secs(30));
    if let Some(ca) = &c.ca_file {
        b = b.add_root_certificate(reqwest::Certificate::from_pem(&std::fs::read(ca).with_context(|| format!("cannot read the CA file {ca}"))?)?);
    }
    if let Some(r) = &c.resolve {
        let (host, addr) = r.split_once('=').context("`resolve` must look like host=ip:port")?;
        b = b.resolve(host, addr.parse().context("`resolve` has an invalid address")?);
    }
    Ok(b.build()?)
}

fn authed(c: &ElasticCfg, req: reqwest::blocking::RequestBuilder, api_key: &Option<String>, password: &Option<String>) -> reqwest::blocking::RequestBuilder {
    match (api_key, &c.user) {
        (Some(k), _) => req.header("Authorization", format!("ApiKey {k}")),
        (None, Some(u)) => req.basic_auth(u, password.clone()),
        _ => req,
    }
}

fn fetch_raw(c: &ElasticCfg, since: Option<&str>) -> Result<Batch> {
    let http = client(c)?;
    let api_key = read_secret(&c.api_key_file)?;
    let password = read_secret(&c.password_file)?;
    // only what is newer than the last read (less the overlap); inserting is idempotent, so re-reading a few documents is harmless
    let from = since.and_then(curru_core::parse_micros).map(|us| curru_core::to_iso_utc(&chrono::DateTime::from_timestamp_micros(us - OVERLAP_MINUTES * 60 * 1_000_000).map(|d| d.to_rfc3339()).unwrap_or_default()));
    let query = match &from { Some(f) => json!({ "range": { "@timestamp": { "gte": f } } }), None => json!({ "match_all": {} }) };
    let mut out = Batch::default();
    let mut after: Option<Value> = None;
    loop {
        let mut body = json!({ "size": 200, "query": query, "sort": [{ "@timestamp": "asc" }, { "_doc": "asc" }] });
        if let Some(a) = &after { body["search_after"] = a.clone(); }
        let mut req = http.post(format!("{}/{}/_search", c.url.trim_end_matches('/'), c.index)).json(&body);
        req = authed(c, req, &api_key, &password);
        let resp = req.send().map_err(|e| anyhow::anyhow!("cannot reach Elastic ({})", if e.is_connect() { "connection refused" } else if e.is_timeout() { "timeout" } else { "TLS or network error" }))?;
        match resp.status().as_u16() { 200 => {}, 401 | 403 => bail!("Elastic rejected the credentials (HTTP {})", resp.status()), s => bail!("Elastic answered HTTP {s}") }
        let v: Value = resp.json()?;
        let hits = v["hits"]["hits"].as_array().cloned().unwrap_or_default();
        if hits.is_empty() { break; }
        for h in &hits {
            if let Some(ts) = h["_source"]["@timestamp"].as_str() { if out.newest.as_deref().is_none_or(|n| curru_core::parse_micros(ts) > curru_core::parse_micros(n)) { out.newest = Some(ts.to_string()); } }
            match to_doc(&h["_source"], h["_id"].as_str().unwrap_or(""), c.min_level, "elastic") { Ok(d) => out.docs.push(d), Err(why) => *out.skipped.entry(why).or_default() += 1 }
        }
        if hits.len() < 200 { break; }
        after = hits.last().and_then(|h| h.get("sort")).cloned();
    }
    Ok(out)
}

/// How many documents are in the index right now (the CLI path, `curru check`, one cheap `_count`): proves the connection, the credentials and the index name all at once.
pub fn fetch(c: &ElasticCfg) -> Result<usize> {
    let http = client(c)?;
    let req = authed(c, http.post(format!("{}/{}/_count", c.url.trim_end_matches('/'), c.index)).json(&json!({})), &read_secret(&c.api_key_file)?, &read_secret(&c.password_file)?);
    let resp = req.send().map_err(|e| anyhow::anyhow!("cannot reach Elastic ({})", if e.is_connect() { "connection refused" } else if e.is_timeout() { "timeout" } else { "TLS or network error" }))?;
    match resp.status().as_u16() { 200 => {}, 401 | 403 => bail!("Elastic rejected the credentials (HTTP {})", resp.status()), s => bail!("Elastic answered HTTP {s}") }
    Ok(resp.json::<Value>()?["count"].as_u64().unwrap_or(0) as usize)
}
