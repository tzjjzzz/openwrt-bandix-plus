//! Minimal, bounds-checked ctnetlink decoding. No shell output parsing.
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Tuple {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub protocol: u8,
    pub source_port: u16,
    pub destination_port: u16,
    pub icmp: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    pub id: u32,
    pub zone: u16,
    pub original: Tuple,
    pub reply: Tuple,
}

#[derive(Clone, Debug)]
pub struct Record {
    pub key: Key,
    pub bytes: Option<[u64; 2]>,
    pub destroyed: bool,
    pub created: bool,
}

pub fn attributes(mut bytes: &[u8]) -> Result<Vec<(u16, &[u8])>, String> {
    let mut result = Vec::new();
    while !bytes.is_empty() {
        if bytes.len() < 4 {
            return Err("short netlink attribute".into());
        }
        let length = u16::from_ne_bytes([bytes[0], bytes[1]]) as usize;
        if length < 4 || length > bytes.len() {
            return Err("invalid netlink attribute length".into());
        }
        let kind = u16::from_ne_bytes([bytes[2], bytes[3]]) & 0x3fff;
        result.push((kind, &bytes[4..length]));
        let aligned = (length + 3) & !3;
        if aligned > bytes.len() {
            if length == bytes.len() {
                break;
            }
            return Err("short netlink padding".into());
        }
        bytes = &bytes[aligned..];
    }
    Ok(result)
}

fn field(mut bytes: &[u8], wanted: u16) -> Option<&[u8]> {
    let mut found = None;
    while !bytes.is_empty() {
        if bytes.len() < 4 {
            return None;
        }
        let length = u16::from_ne_bytes([bytes[0], bytes[1]]) as usize;
        if length < 4 || length > bytes.len() {
            return None;
        }
        let kind = u16::from_ne_bytes([bytes[2], bytes[3]]) & 0x3fff;
        if kind == wanted && found.is_none() {
            found = Some(&bytes[4..length]);
        }
        let aligned = (length + 3) & !3;
        if aligned > bytes.len() {
            if length == bytes.len() {
                break;
            }
            return None;
        }
        bytes = &bytes[aligned..];
    }
    found
}

fn address(attrs: &[u8], v4: u16, v6: u16) -> Option<IpAddr> {
    if let Some(b) = field(attrs, v4) {
        return Some(Ipv4Addr::from(<[u8; 4]>::try_from(b).ok()?).into());
    }
    Some(Ipv6Addr::from(<[u8; 16]>::try_from(field(attrs, v6)?).ok()?).into())
}

fn tuple(bytes: &[u8]) -> Option<Tuple> {
    let ips = field(bytes, 1)?;
    let proto = field(bytes, 2)?;
    let port = |kind| {
        field(proto, kind)
            .and_then(|b| b.try_into().ok())
            .map(u16::from_be_bytes)
            .unwrap_or(0)
    };
    let mut icmp = Vec::new();
    for kind in 4..=9 {
        if let Some(b) = field(&proto, kind) {
            icmp.push(kind as u8);
            icmp.extend_from_slice(b);
        }
    }
    Some(Tuple {
        src: address(ips, 1, 3)?,
        dst: address(ips, 2, 4)?,
        protocol: *field(proto, 1)?.first()?,
        source_port: port(2),
        destination_port: port(3),
        icmp,
    })
}

pub fn decode(kind: u16, flags: u16, body: &[u8]) -> Option<Record> {
    if kind >> 8 != 1 || !matches!(kind & 255, 0 | 2) || body.len() < 4 {
        return None;
    }
    let attrs = &body[4..];
    let counters = |kind| -> Option<u64> { Some(u64::from_be_bytes(field(field(attrs, kind)?, 2)?.try_into().ok()?)) };
    Some(Record {
        key: Key {
            id: u32::from_be_bytes(field(attrs, 12)?.try_into().ok()?),
            zone: field(attrs, 18)
                .and_then(|b| b.try_into().ok())
                .map(u16::from_be_bytes)
                .unwrap_or(0),
            original: tuple(field(attrs, 1)?)?,
            reply: tuple(field(attrs, 2)?)?,
        },
        bytes: counters(9).zip(counters(10)).map(|(a, b)| [a, b]),
        destroyed: kind & 255 == 2,
        created: kind & 255 == 0 && flags & 0x400 != 0,
    })
}

#[derive(Default)]
pub struct Ledger {
    entries: HashMap<Key, ([u64; 2], u64)>,
    tombstones: HashMap<Key, u64>,
    pub generation: u64,
}

impl Ledger {
    // A snapshot can race a DESTROY event. Monotone counters and tombstones
    // prevent both a stale dump and a repeated event from counting twice.
    pub fn observe(&mut self, record: &Record, baseline: bool) -> [u64; 2] {
        if self.tombstones.contains_key(&record.key) {
            return [0; 2];
        }
        let mut delta = [0; 2];
        if let Some(current) = record.bytes {
            let previous = self
                .entries
                .entry(record.key.clone())
                .or_insert((if baseline { current } else { [0; 2] }, self.generation));
            for direction in 0..2 {
                delta[direction] = current[direction].saturating_sub(previous.0[direction]);
                previous.0[direction] = previous.0[direction].max(current[direction]);
            }
            previous.1 = self.generation;
        } else if record.created {
            self.entries.entry(record.key.clone()).or_insert(([0; 2], self.generation));
        }
        if record.destroyed {
            self.entries.remove(&record.key);
            self.tombstones.insert(record.key.clone(), self.generation);
        }
        delta
    }

    pub fn finish_dump(&mut self) {
        let generation = self.generation;
        self.entries.retain(|_, (_, seen)| *seen + 2 >= generation);
        self.tombstones.retain(|_, seen| *seen + 2 >= generation);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record(id: u32, bytes: u64) -> Record {
        let original = Tuple {
            src: "10.0.0.2".parse().unwrap(),
            dst: "1.1.1.1".parse().unwrap(),
            protocol: 6,
            source_port: 1234,
            destination_port: 443,
            icmp: vec![],
        };
        Record {
            key: Key {
                id,
                zone: 0,
                reply: Tuple {
                    src: original.dst,
                    dst: "2.2.2.2".parse().unwrap(),
                    source_port: 443,
                    destination_port: 9000,
                    ..original.clone()
                },
                original,
            },
            bytes: Some([bytes, bytes * 2]),
            destroyed: false,
            created: false,
        }
    }
    #[test]
    fn baseline_and_destroy_race() {
        let mut l = Ledger::default();
        assert_eq!(l.observe(&record(1, 100), true), [0, 0]);
        assert_eq!(l.observe(&record(1, 150), false), [50, 100]);
        assert_eq!(l.observe(&record(1, 120), false), [0, 0]);
        let mut r = record(1, 170);
        r.destroyed = true;
        assert_eq!(l.observe(&r, false), [20, 40]);
        assert_eq!(l.observe(&r, false), [0, 0]);
        assert_eq!(l.observe(&record(1, 160), false), [0, 0]);
        assert_eq!(l.observe(&record(2, 90), false), [90, 180]);
    }
    #[test]
    fn new_event_during_baseline() {
        let mut l = Ledger::default();
        let mut r = record(1, 0);
        r.bytes = None;
        r.created = true;
        l.observe(&r, true);
        assert_eq!(l.observe(&record(1, 100), true), [100, 200]);
    }
    fn nla(kind: u16, value: &[u8]) -> Vec<u8> {
        let length = (value.len() + 4) as u16;
        let mut attribute = Vec::with_capacity((length as usize + 3) & !3);
        attribute.extend_from_slice(&length.to_ne_bytes());
        attribute.extend_from_slice(&kind.to_ne_bytes());
        attribute.extend_from_slice(value);
        attribute.resize((attribute.len() + 3) & !3, 0);
        attribute
    }

    fn nested(kind: u16, attributes: &[Vec<u8>]) -> Vec<u8> {
        let bytes: Vec<u8> = attributes.iter().flatten().copied().collect();
        nla(kind, &bytes)
    }

    fn tuple(kind: u16, src: [u8; 4], dst: [u8; 4], source_port: u16, destination_port: u16) -> Vec<u8> {
        nested(
            kind,
            &[
                nested(1, &[nla(1, &src), nla(2, &dst)]),
                nested(
                    2,
                    &[
                        nla(1, &[6]),
                        nla(2, &source_port.to_be_bytes()),
                        nla(3, &destination_port.to_be_bytes()),
                    ],
                ),
            ],
        )
    }

    #[test]
    fn decodes_ipv4_tcp_record_without_attribute_vectors() {
        let original = tuple(1, [10, 0, 0, 2], [1, 1, 1, 1], 1234, 443);
        let reply = tuple(2, [1, 1, 1, 1], [10, 0, 0, 2], 443, 1234);
        let original_counters = nested(9, &[nla(2, &100_u64.to_be_bytes())]);
        let reply_counters = nested(10, &[nla(2, &200_u64.to_be_bytes())]);
        let mut body = vec![0, 0, 0, 0];
        for attribute in [
            original,
            reply,
            nla(12, &42_u32.to_be_bytes()),
            original_counters,
            reply_counters,
        ] {
            body.extend(attribute);
        }

        let record = decode(0x100, 0x400, &body).expect("valid conntrack record");
        assert_eq!(record.key.id, 42);
        assert_eq!(record.key.original.src, "10.0.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(record.key.original.dst, "1.1.1.1".parse::<IpAddr>().unwrap());
        assert_eq!(record.key.original.source_port, 1234);
        assert_eq!(record.key.original.destination_port, 443);
        assert_eq!(record.key.original.protocol, 6);
        assert_eq!(record.bytes, Some([100, 200]));
        assert!(record.created);
        assert!(!record.destroyed);
    }

    #[test]
    fn malformed_trailing_attribute_invalidates_field() {
        let valid = nla(12, &42_u32.to_be_bytes());
        let mut attrs = valid;
        attrs.extend_from_slice(&[1, 0, 1, 0]);
        assert!(field(&attrs, 12).is_none());
    }

    #[test]
    fn malformed_attributes() {
        assert!(attributes(&[1, 0, 1, 0]).is_err());
        assert!(attributes(&[8, 0, 1, 0]).is_err());
        assert!(decode(0x100, 0, &[2, 0, 0, 0]).is_none());
    }
}
