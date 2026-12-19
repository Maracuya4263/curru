//! A real alert produced by Kibana 8.15.3 (detection rule "Kerberoasting lab" with a MITRE mapping), as `.alerts-security.alerts-default` stores it:
//! flat dotted keys, the technique only inside `kibana.alert.rule.threat`.
use serde_json::{json, Value};

fn real() -> Value { serde_json::from_str(include_str!("fixtures/elastic_alert_kibana.json")).unwrap() }

#[test]
fn a_real_kibana_alert_keeps_its_mitre_mapping() {
    let d = curru::wazuh::to_doc(&real(), "id", 0, "elastic").unwrap();
    assert_eq!(d["technique_id"], "T1558.003", "the sub-technique must win over its parent");
    assert_eq!(d["tacticas"], json!(["TA0006"]));
    assert_eq!(d["descripcion"], "Kerberoasting lab");
    assert_eq!(d["fuente"], "elastic");
    assert_eq!(d["nivel"], 11);
    assert_eq!(d["usuario"], "bob1");
    assert_eq!(d["ip"], "10.0.0.5");
}

#[test]
fn a_rule_without_a_technique_is_still_accepted_without_one() {
    let mut r = real();
    r["kibana.alert.rule.threat"] = json!([]);
    let d = curru::wazuh::to_doc(&r, "id", 0, "elastic").unwrap();
    assert!(d.get("technique_id").is_none());
}

#[test]
fn a_parent_technique_is_used_when_the_rule_names_no_sub_technique() {
    let mut r = real();
    r["kibana.alert.rule.threat"] = json!([{"framework":"MITRE ATT&CK","tactic":{"id":"TA0001","name":"Initial Access"},"technique":[{"id":"T1190","name":"x"}]}]);
    let d = curru::wazuh::to_doc(&r, "id", 0, "elastic").unwrap();
    assert_eq!(d["technique_id"], "T1190");
    assert_eq!(d["tacticas"], json!(["TA0001"]));
}

#[test]
fn ecs_threat_fields_still_work() {
    let mut r = real();
    r.as_object_mut().unwrap().remove("kibana.alert.rule.threat");
    r["threat"] = json!({"technique":{"id":["T1558.003"]},"tactic":{"id":["TA0006"]}});
    let d = curru::wazuh::to_doc(&r, "id", 0, "elastic").unwrap();
    assert_eq!(d["technique_id"], "T1558.003");
}
