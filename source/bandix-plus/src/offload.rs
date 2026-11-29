//! Reconcile fw4 flow-admission rules from the in-process rate-limit policy.
//! The helper chain returns to the original forward rule, never accepts traffic.
use crate::topology::TopologySnapshot;
use crate::utils::system_utils;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::net::IpAddr;
use std::process::{Command, Stdio};

const OWNER: &str = "bandix-plus:selective-offload-v1";
const IFACES: &str = "bxp_noif";
const V4: &str = "bxp_no4";
const V6: &str = "bxp_no6";

#[derive(Clone, Default, Debug)]
pub struct Targets {
    pub interfaces: BTreeSet<String>,
    pub macs: BTreeSet<[u8; 6]>,
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
struct Exclusions {
    interfaces: BTreeSet<String>,
    addresses: BTreeSet<String>,
}

#[derive(Default)]
pub struct Manager {
    applied: HashMap<String, String>,
    cleared: BTreeSet<String>,
}

fn run_nft(args: &[&str]) -> anyhow::Result<Option<Value>> {
    let result = Command::new("nft").env("LC_ALL", "C").args(args).output()?;
    if !result.status.success() {
        let error = String::from_utf8_lossy(&result.stderr);
        if error.contains("No such file or directory") {
            return Ok(None);
        }
        anyhow::bail!("nft query failed: {error}");
    }
    Ok(Some(serde_json::from_slice(&result.stdout)?))
}

fn transaction(commands: Vec<Value>) -> anyhow::Result<()> {
    if commands.is_empty() {
        return Ok(());
    }
    let mut child = Command::new("nft")
        .env("LC_ALL", "C")
        .args(["-j", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&json!({"nftables": commands}))?)?;
    let output = child.wait_with_output()?;
    anyhow::ensure!(
        output.status.success(),
        "nft transaction failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn canonical(cidr: &str) -> Option<(IpAddr, u8)> {
    let (address, prefix) = cidr.split_once('/').unwrap_or((cidr, ""));
    let ip: IpAddr = address.parse().ok()?;
    let bits = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = if prefix.is_empty() { bits } else { prefix.parse().ok()? };
    if prefix > bits {
        return None;
    }
    let value = match ip {
        IpAddr::V4(a) => u32::from(a) as u128,
        IpAddr::V6(a) => u128::from(a),
    };
    let mask = if prefix == 0 { 0 } else { u128::MAX << (bits - prefix) };
    let network = value & mask;
    Some((
        if bits == 32 {
            IpAddr::from((network as u32).to_be_bytes())
        } else {
            IpAddr::from(network.to_be_bytes())
        },
        prefix,
    ))
}

fn contains(outer: &(IpAddr, u8), inner: &(IpAddr, u8)) -> bool {
    if outer.0.is_ipv4() != inner.0.is_ipv4() || outer.1 > inner.1 {
        return false;
    }
    canonical(&format!("{}/{}", inner.0, outer.1)) == Some(*outer)
}

fn networks(addresses: &BTreeSet<String>, ipv6: bool) -> Vec<(IpAddr, u8)> {
    let mut entries: Vec<_> = addresses
        .iter()
        .filter_map(|a| canonical(a))
        .filter(|(a, _)| a.is_ipv6() == ipv6)
        .collect();
    entries.sort_by_key(|(ip, bits)| (*bits, *ip));
    entries.dedup();
    let mut result = Vec::new();
    for entry in entries {
        if !result.iter().any(|other| contains(other, &entry)) {
            result.push(entry);
        }
    }
    result
}

fn expression_set(values: &[(IpAddr, u8)]) -> Vec<Value> {
    values
        .iter()
        .map(|(addr, len)| json!({"prefix":{"addr":addr.to_string(),"len":len}}))
        .collect()
}

fn rule_object(family: &str, chain: &str, expressions: Vec<Value>) -> Value {
    json!({"family":family,"table":"fw4","chain":chain,"expr":expressions})
}

fn return_match(left: Value, right: Value) -> Vec<Value> {
    vec![json!({"match":{"op":"==","left":left,"right":right}}), json!({"return":null})]
}

fn gate_rules(family: &str, chain: &str, flow: &Value) -> Vec<Value> {
    let mut rules = Vec::new();
    for key in ["iifname", "oifname"] {
        rules.push(rule_object(
            family,
            chain,
            return_match(json!({"meta":{"key":key}}), json!(format!("@{IFACES}"))),
        ));
    }
    for (protocol, set) in [("ip", V4), ("ip6", V6)] {
        if (family == "ip" && protocol == "ip6") || (family == "ip6" && protocol == "ip") {
            continue;
        }
        for field in ["saddr", "daddr"] {
            rules.push(rule_object(
                family,
                chain,
                return_match(json!({"payload":{"protocol":protocol,"field":field}}), json!(format!("@{set}"))),
            ));
        }
    }
    rules.push(rule_object(family, chain, vec![flow.clone()]));
    rules
}

// Ignore changing packet counters when deciding whether to rewrite rules.
fn scrub_counters(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                if key == "counter" {
                    *item = json!({});
                } else {
                    scrub_counters(item);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                scrub_counters(item);
            }
        }
        _ => {}
    }
}

// Older libnftables JSON schemas omit set comments. A set is owned only
// when a previously verified, marked gate refers to that exact named set.
fn gate_owns_set(gates: &BTreeMap<String, Value>, name: &str) -> bool {
    let reference = format!("@{name}");
    gates.values().any(|gate| {
        gate["nftables"].as_array().into_iter().flatten()
            .filter_map(|item| item.pointer("/rule/expr").and_then(Value::as_array))
            .flatten()
            .any(|expr| expr.pointer("/match/right").and_then(Value::as_str) == Some(reference.as_str()))
    })
}

fn forward_rules_contain_flow(items: &[Value]) -> bool {
    items
        .iter()
        .filter_map(|x| x.pointer("/rule/expr").and_then(Value::as_array))
        .flatten()
        .any(|e| e.get("flow").is_some())
}

impl Manager {
    pub fn reconcile(&mut self, enabled: bool, targets: &Targets, topology: &TopologySnapshot) -> anyhow::Result<()> {
        let mut desired = Exclusions::default();
        if enabled {
            desired.interfaces = targets.interfaces.clone();
            for iface in topology.interfaces() {
                if targets.interfaces.contains(&iface.name) {
                    desired
                        .addresses
                        .extend(iface.ipv4_cidrs.iter().chain(&iface.ipv6_cidrs).cloned());
                }
            }
            if !targets.macs.is_empty() {
                for neighbor in system_utils::list_neighbors()? {
                    if targets.macs.contains(&neighbor.mac) {
                        desired.addresses.insert(neighbor.ip);
                    }
                }
            }
        }
        for family in ["inet", "bridge", "ip", "ip6"] {
            self.table(family, enabled, &desired)?;
        }
        // Only newly excluded addresses are disconnected. Keep failed deletions
        // pending so a temporary conntrack failure is retried on the next pass.
        let wanted: BTreeSet<_> = networks(&desired.addresses, false)
            .into_iter()
            .chain(networks(&desired.addresses, true))
            .map(|(ip, len)| format!("{ip}/{len}"))
            .collect();
        self.cleared.retain(|address| wanted.contains(address));
        for address in wanted.difference(&self.cleared).cloned().collect::<Vec<_>>() {
            let family = if address.contains(':') { "ipv6" } else { "ipv4" };
            let mut success = true;
            for selector in ["--orig-src", "--reply-src"] {
                let result = Command::new("conntrack")
                    .env("LC_ALL", "C")
                    .args(["-D", "-f", family, selector, &address])
                    .output()?;
                let error = String::from_utf8_lossy(&result.stderr);
                if !result.status.success() && !error.contains("0 flow entries") {
                    success = false;
                    log::warn!("conntrack targeted removal {address}: {error}");
                }
            }
            if success {
                self.cleared.insert(address);
            }
        }
        Ok(())
    }

    fn table(&mut self, family: &str, enabled: bool, desired: &Exclusions) -> anyhow::Result<()> {
        let Some(mut forward) = run_nft(&["-j", "-a", "list", "chain", family, "fw4", "forward"])? else {
            self.applied.remove(family);
            return Ok(());
        };
        let items = forward["nftables"].as_array().cloned().unwrap_or_default();
        let forward_rules: Vec<_> = items.iter().filter_map(|x| x.get("rule").cloned()).collect();
        let mut flows = BTreeMap::new();
        let mut existing = BTreeMap::new();
        // Every flowtable has its own gate. A restarted process can recover the
        // original flow expression from the last rule in its owned gate.
        for rule in &forward_rules {
            for expr in rule["expr"].as_array().into_iter().flatten() {
                if let Some(flow) = expr.get("flow") {
                    let table = flow["flowtable"]
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("missing flowtable name"))?;
                    anyhow::ensure!(
                        table
                            .trim_start_matches('@')
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_'),
                        "unsupported flowtable name"
                    );
                    flows.insert(format!("bxp_gate_{}", table.trim_start_matches('@')), expr.clone());
                }
                if let Some(target) = expr.pointer("/jump/target").and_then(Value::as_str) {
                    if target.starts_with("bxp_gate_") {
                        existing.insert(target.to_string(), Value::Null);
                    }
                }
            }
        }
        for name in flows.keys().chain(existing.keys()).cloned().collect::<BTreeSet<_>>() {
            if let Some(gate) = run_nft(&["-j", "list", "chain", family, "fw4", &name])? {
                let contents = gate["nftables"]
                    .as_array()
                    .ok_or_else(|| anyhow::anyhow!("invalid gate JSON"))?;
                anyhow::ensure!(
                    contents
                        .iter()
                        .any(|x| x.pointer("/chain/comment").and_then(Value::as_str) == Some(OWNER)),
                    "chain name collision: {name}"
                );
                let flow = contents
                    .iter()
                    .filter_map(|x| x.pointer("/rule/expr").and_then(Value::as_array))
                    .flatten()
                    .find(|e| e.get("flow").is_some())
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("owned gate missing flow expression"))?;
                flows.insert(name.clone(), flow);
                existing.insert(name, gate);
            }
        }
        if flows.is_empty() {
            return Ok(());
        }
        scrub_counters(&mut forward);
        let fingerprint = format!("{enabled}:{desired:?}:{forward}:{existing:?}");
        if self.applied.get(family) == Some(&fingerprint) {
            return Ok(());
        }
        let mut commands = Vec::new();
        if enabled {
            for (name, kind, elems) in [
                (
                    IFACES,
                    "ifname",
                    desired.interfaces.iter().map(|s| json!(s)).collect::<Vec<_>>(),
                ),
                (V4, "ipv4_addr", expression_set(&networks(&desired.addresses, false))),
                (V6, "ipv6_addr", expression_set(&networks(&desired.addresses, true))),
            ] {
                let old = run_nft(&["-j", "list", "set", family, "fw4", name])?;
                if old.is_some() {
                    anyhow::ensure!(
                        gate_owns_set(&existing, name),
                        "set name collision: {name}"
                    );
                    commands.push(json!({"flush":{"set":{"family":family,"table":"fw4","name":name}}}));
                } else {
                    let mut set = json!({"family":family,"table":"fw4","name":name,"type":kind});
                    if name != IFACES {
                        set["flags"] = json!(["interval"]);
                    }
                    commands.push(json!({"add":{"set":set}}));
                }
                if !elems.is_empty() {
                    commands.push(json!({"add":{"element":{"family":family,"table":"fw4","name":name,"elem":elems}}}));
                }
            }
            for (name, flow) in &flows {
                if existing.contains_key(name) {
                    commands.push(json!({"flush":{"chain":{"family":family,"table":"fw4","name":name}}}));
                } else {
                    commands.push(json!({"add":{"chain":{"family":family,"table":"fw4","name":name,"comment":OWNER}}}));
                }
                for rule in gate_rules(family, name, flow) {
                    commands.push(json!({"add":{"rule":rule}}));
                }
            }
        }
        for mut rule in forward_rules {
            let mut changed = false;
            for expr in rule["expr"]
                .as_array_mut()
                .ok_or_else(|| anyhow::anyhow!("missing rule expressions"))?
            {
                if enabled && expr.get("flow").is_some() {
                    let name = flows
                        .iter()
                        .find(|(_, flow)| *flow == expr)
                        .map(|(name, _)| name.clone())
                        .unwrap();
                    *expr = json!({"jump":{"target":name}});
                    changed = true;
                } else if !enabled {
                    if let Some(flow) = expr
                        .pointer("/jump/target")
                        .and_then(Value::as_str)
                        .and_then(|name| flows.get(name))
                    {
                        *expr = flow.clone();
                        changed = true;
                    }
                }
            }
            if changed {
                commands.push(json!({"replace":{"rule":rule}}));
            }
        }
        if !enabled {
            for name in existing.keys() {
                commands.push(json!({"flush":{"chain":{"family":family,"table":"fw4","name":name}}}));
                commands.push(json!({"delete":{"chain":{"family":family,"table":"fw4","name":name}}}));
            }
            for name in [IFACES, V4, V6] {
                if run_nft(&["-j", "list", "set", family, "fw4", name])?.is_some() {
                    let owned = gate_owns_set(&existing, name);
                    if owned {
                        commands.push(json!({"delete":{"set":{"family":family,"table":"fw4","name":name}}}));
                    }
                }
            }
        }
        transaction(commands)?;
        if enabled && forward_rules_contain_flow(&items) {
            self.cleared.clear();
        }
        self.applied.insert(family.to_string(), fingerprint);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_and_overlap() {
        let addresses = ["172.16.0.1/24", "172.16.0.247", "2001:db8::1/64", "2001:db8::2"]
            .map(String::from)
            .into();
        assert_eq!(networks(&addresses, false), vec![("172.16.0.0".parse().unwrap(), 24)]);
        assert_eq!(networks(&addresses, true), vec![("2001:db8::".parse().unwrap(), 64)]);
        assert!(canonical("10.1.1.1/33").is_none());
    }
    #[test]
    fn gate_preserves_firewall_verdict() {
        let rules = gate_rules("inet", "bxp_gate_ft", &json!({"flow":{"op":"add","flowtable":"@ft"}}));
        assert_eq!(rules.len(), 7);
        for rule in &rules[..6] {
            assert!(rule["expr"][1].get("return").is_some());
            assert!(!rule.to_string().contains("accept"));
        }
        assert!(rules[6]["expr"][0].get("flow").is_some());
    }
    #[test]
    #[ignore = "requires root in an isolated network namespace and nft/ip binaries"]
    fn nft_namespace_lifecycle() {
        let status = Command::new("ip")
            .args(["link", "add", "bxtest", "type", "dummy"])
            .status()
            .unwrap();
        assert!(status.success());
        assert!(
            Command::new("ip")
                .args(["link", "set", "bxtest", "up"])
                .status()
                .unwrap()
                .success()
        );
        transaction(vec![
            json!({"add":{"table":{"family":"inet","name":"fw4"}}}),
            json!({"add":{"flowtable":{"family":"inet","table":"fw4","name":"ft","hook":"ingress","prio":0,"dev":["bxtest"]}}}),
            json!({"add":{"chain":{"family":"inet","table":"fw4","name":"forward","type":"filter","hook":"forward","prio":0}}}),
            json!({"add":{"rule":rule_object("inet","forward",vec![json!({"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":{"set":["tcp","udp"]}}}),json!({"flow":{"op":"add","flowtable":"@ft"}})])}}),
        ]).unwrap();
        let mut manager = Manager::default();
        let desired = Exclusions {
            interfaces: ["guest".into()].into(),
            addresses: ["172.16.0.1/24".into(), "2001:db8::1/64".into()].into(),
        };
        manager.table("inet", true, &desired).unwrap();
        manager.table("inet", true, &desired).unwrap();
        let forward = run_nft(&["-j", "list", "chain", "inet", "fw4", "forward"]).unwrap().unwrap();
        assert!(forward.to_string().contains("bxp_gate_ft"));
        // A fresh process must recover ownership and restore the original rule.
        Manager::default().table("inet", false, &Exclusions::default()).unwrap();
        let restored = run_nft(&["-j", "list", "chain", "inet", "fw4", "forward"])
            .unwrap()
            .unwrap()
            .to_string();
        assert!(restored.contains("flowtable"));
        assert!(!restored.contains("bxp_gate_ft"));
        transaction(vec![json!({"add":{"set":{"family":"inet","table":"fw4","name":V4,"type":"ipv4_addr"}}})]).unwrap();
        Manager::default().table("inet", false, &Exclusions::default()).unwrap();
        assert!(run_nft(&["-j", "list", "set", "inet", "fw4", V4]).unwrap().is_some(), "cleanup preserves unowned sets");
    }
}
