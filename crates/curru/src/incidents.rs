//! Builds the incident objects the console expects (same shape and Spanish keys as the reference API) from stored findings, using the correlation engine in `curru-core`.
use crate::attack::Catalog;
use curru_core::{correlate, Alert, Config, Level};
use serde_json::{json, Value};
use std::collections::HashSet;

const GENERIC_USERS: [&str; 7] = ["", "-", "root", "system", "nt authority\\system", "unknown", "n/a"];

fn sv<'a>(v: &'a Value, k: &str) -> &'a str { v.get(k).and_then(|x| x.as_str()).unwrap_or("") }

fn to_alert(a: &Value) -> Alert {
    let opt = |k: &str| { let s = sv(a, k); if s.is_empty() { None } else { Some(s.to_string()) } };
    Alert { id: sv(a, "wazuh_finding_id").into(), timestamp: sv(a, "fecha").into(), ip: opt("ip"), user: opt("usuario"), action: opt("accion"),
            tactics: a["tacticas"].as_array().map(|t| t.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default(), technique: opt("technique_id"),
            score: a["puntaje"].as_f64().unwrap_or(0.0), agent: opt("agente") }
}

pub fn level_name(l: Level) -> &'static str { match l { Level::Critical => "critico", Level::High => "alto", Level::Medium => "medio", Level::Low => "bajo" } }

/// Incidents from stored findings, highest risk first.
pub fn build(stored: &[Value], cat: &Catalog, shared_ips: &HashSet<String>) -> Vec<Value> {
    let alerts: Vec<Alert> = stored.iter().map(to_alert).collect();
    let cfg = Config { shared_ips: shared_ips.iter().cloned().collect(), ..Config::default() };
    let names = cat.tactic_names();
    let place: std::collections::HashMap<&str, usize> = cat.tactics.iter().enumerate().map(|(i, (id, _))| (id.as_str(), i)).collect();
    correlate(&alerts, &cfg).into_iter().map(|inc| {
        let g: Vec<&Value> = inc.findings.iter().map(|&i| &stored[i as usize]).collect();
        let uniq = |f: &dyn Fn(&Value) -> String| { let mut v: Vec<String> = g.iter().map(|a| f(a)).filter(|x| !x.is_empty()).collect(); v.sort(); v.dedup(); v };
        let ips = uniq(&|a| sv(a, "ip").to_string());
        let users = uniq(&|a| { let u = sv(a, "usuario"); if GENERIC_USERS.contains(&u.to_lowercase().as_str()) { String::new() } else { u.to_string() } });
        let agents = uniq(&|a| sv(a, "agente").to_string());
        let teams = uniq(&|a| a["contexto"]["equipo"].as_str().unwrap_or("").to_string());
        let worst = g.iter().fold(g[0], |m, a| if a["puntaje"].as_f64().unwrap_or(0.0) > m["puntaje"].as_f64().unwrap_or(0.0) { a } else { m });
        let order = &inc.tactics_in_order;
        let stages = order.iter().map(|t| names.get(t).cloned().unwrap_or(t.clone())).collect::<Vec<_>>().join(" → ");
        let why = format!("{}{}{}", if order.len() > 1 { format!("{} etapas de ataque en orden: {stages}. ", order.len()) } else if !order.is_empty() { format!("Una sola etapa: {stages}. ") } else { "Sin técnica asignada. ".into() },
            if ips.is_empty() { String::new() } else { format!("Origen {}. ", ips.join(", ")) },
            if users.is_empty() { String::new() } else { format!("Cuentas: {}{}.", users.iter().take(4).cloned().collect::<Vec<_>>().join(", "), if users.len() > 4 { "…" } else { "" }) });
        let mut sorted_tac = order.clone(); sorted_tac.sort_by_key(|t| place.get(t.as_str()).copied().unwrap_or(99));
        json!({
            "id": inc.id, "riesgo": inc.risk, "nivel": level_name(inc.level),
            "desglose": {"severidad_maxima": inc.breakdown.max_severity, "etapas_extra": inc.breakdown.extra_stages, "repeticion": inc.breakdown.repetition, "secuencia": inc.breakdown.sequence},
            "titulo": sv(worst, "descripcion"), "porque": why.trim(), "n_hallazgos": g.len(), "desde": sv(g[0], "fecha"), "hasta": sv(g[g.len() - 1], "fecha"),
            "ips": ips, "usuarios": users, "agentes": agents, "equipos": teams, "tacticas": sorted_tac, "tacticas_en_orden": order,
            "tecnicas": inc.techniques.iter().map(|(t, n)| json!({"id": t, "n": n})).collect::<Vec<_>>(),
            "demo": g.iter().all(|a| sv(a, "fuente").starts_with("demo")),
            "hallazgos": g.iter().map(|a| json!({"id": sv(a, "wazuh_finding_id"), "tactica": a["tacticas"].as_array().and_then(|t| t.first()).cloned().unwrap_or(Value::Null), "fecha": sv(a, "fecha"), "titulo": sv(a, "descripcion"),
                "puntaje": a["puntaje"], "tecnica": a.get("technique_id").cloned().unwrap_or(Value::Null), "accion": sv(a, "accion"), "usuario": sv(a, "usuario"), "ip": sv(a, "ip"), "contexto": a.get("contexto").cloned().unwrap_or(json!({}))})).collect::<Vec<_>>(),
        })
    }).collect()
}
