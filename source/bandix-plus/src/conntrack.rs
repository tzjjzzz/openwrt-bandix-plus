//! One ctnetlink socket owns subscription, periodic dumps and accounting.
//! The blocking socket runs outside Tokio workers. Only cumulative snapshots
//! cross into the existing monitor; eBPF counters are replaced for these ifaces.
use crate::conntrack_wire::{Key, Ledger, Record, decode};
use crate::utils::system_utils;
use bandix_plus_common::{DeviceTrafficKey, InterfaceTrafficKey, TrafficValue};
use serde::Serialize;
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Default)]
pub struct Snapshot {
    pub interfaces: HashMap<InterfaceTrafficKey, TrafficValue>,
    pub devices: HashMap<DeviceTrafficKey, TrafficValue>,
    pub status: Status,
}

#[derive(Clone, Default, Serialize)]
pub struct Status {
    pub enabled_interfaces: Vec<String>,
    pub completed_dumps: u64,
    pub received_events: u64,
    pub lost_event_batches: u64,
    pub missing_counter_records: u64,
    pub last_update_ms: u64,
    pub error: Option<String>,
}

pub struct Collector {
    snapshot: Arc<Mutex<Arc<Snapshot>>>,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Collector {
    pub fn start(ifaces: Vec<String>, interval: u64) -> anyhow::Result<Self> {
        anyhow::ensure!(
            std::fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_acct")?.trim() == "1",
            "conntrack statistics requires net.netfilter.nf_conntrack_acct=1 before creating connections"
        );
        let socket = Socket::open()?;
        let mut initial = Snapshot::default();
        initial.status.enabled_interfaces = ifaces.clone();
        let snapshot = Arc::new(Mutex::new(Arc::new(initial)));
        let stop = Arc::new(AtomicBool::new(false));
        let output = snapshot.clone();
        let should_stop = stop.clone();
        let worker = std::thread::Builder::new().name("bandix-conntrack".into()).spawn(move || {
            if let Err(error) = run(socket, ifaces, interval, &output, &should_stop) {
                log::error!("conntrack collector stopped: {error:#}");
                let mut published = output.lock().unwrap();
                let mut failed = (**published).clone();
                failed.status.error = Some(error.to_string());
                *published = Arc::new(failed);
            }
        })?;
        Ok(Self {
            snapshot,
            stop,
            worker: Some(worker),
        })
    }
    pub fn snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(&self.snapshot.lock().unwrap())
    }
}
impl Drop for Collector {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

struct Socket(OwnedFd);
impl Socket {
    fn open() -> io::Result<Self> {
        // NETLINK_NETFILTER=12, NFNLGRP_CONNTRACK_{NEW,UPDATE,DESTROY}=1,2,3.
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 12) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = Self(unsafe { OwnedFd::from_raw_fd(fd) });
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as u16;
        address.nl_groups = 7;
        let result = unsafe {
            libc::bind(
                fd,
                &address as *const _ as *const libc::sockaddr,
                std::mem::size_of_val(&address) as u32,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        let size: libc::c_int = 1024 * 1024;
        if unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &size as *const _ as *const _,
                std::mem::size_of_val(&size) as u32,
            )
        } < 0
        {
            log::warn!("conntrack receive buffer: {}", io::Error::last_os_error());
        }
        Ok(socket)
    }
    fn dump(&self, sequence: u32) -> io::Result<()> {
        let mut request = Vec::new();
        request.extend_from_slice(&20u32.to_ne_bytes());
        request.extend_from_slice(&0x101u16.to_ne_bytes()); // CT_GET
        request.extend_from_slice(&0x301u16.to_ne_bytes()); // REQUEST|ROOT|MATCH
        request.extend_from_slice(&sequence.to_ne_bytes());
        request.extend_from_slice(&0u32.to_ne_bytes());
        request.extend_from_slice(&[0, 0, 0, 0]); // AF_UNSPEC, both IPv4 and IPv6
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as u16;
        let sent = unsafe {
            libc::sendto(
                self.0.as_raw_fd(),
                request.as_ptr() as *const _,
                request.len(),
                0,
                &address as *const _ as *const _,
                std::mem::size_of_val(&address) as u32,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    fn receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut pfd = libc::pollfd {
            fd: self.0.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pfd, 1, 200) };
        if ready < 0 {
            return Err(io::Error::last_os_error());
        }
        if ready == 0 {
            return Ok(0);
        }
        let n = unsafe { libc::recv(self.0.as_raw_fd(), buffer.as_mut_ptr() as *mut _, buffer.len(), libc::MSG_TRUNC) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n as usize > buffer.len() {
            return Err(io::Error::from_raw_os_error(libc::ENOBUFS));
        }
        Ok(n as usize)
    }
}

#[derive(Clone, Copy)]
struct Owner {
    ifindex: u32,
    mac: [u8; 6],
    reverse: bool,
}

fn owners(ifaces: &[String]) -> anyhow::Result<HashMap<IpAddr, Owner>> {
    let subnet_map = system_utils::list_interface_subnets()?;
    let indexes: HashMap<_, _> = ifaces
        .iter()
        .filter_map(|iface| {
            let path = std::path::Path::new("/sys/class/net").join(iface).join("ifindex");
            let ifindex = std::fs::read_to_string(path).ok()?.trim().parse().ok()?;
            Some((iface.as_str(), ifindex))
        })
        .collect();
    let mut result = HashMap::new();
    for neighbor in system_utils::list_neighbors_filtered(ifaces, &subnet_map)? {
        if let (Ok(ip), Some(&ifindex)) = (neighbor.ip.parse(), indexes.get(neighbor.dev.as_str())) {
            result.insert(
                ip,
                Owner {
                    ifindex,
                    mac: neighbor.mac,
                    reverse: false,
                },
            );
        }
    }
    Ok(result)
}

fn account(snapshot: &mut Snapshot, owner: Owner, version: u8, bytes: [u64; 2]) {
    let [up, down] = if owner.reverse { [bytes[1], bytes[0]] } else { bytes };
    for (direction, delta) in [(1, up), (2, down)] {
        let ik = InterfaceTrafficKey {
            ifindex: owner.ifindex,
            ip_version: version,
            direction,
            _pad: [0; 2],
        };
        let dk = DeviceTrafficKey {
            ifindex: owner.ifindex,
            mac: owner.mac,
            ip_version: version,
            direction,
        };
        let total = &mut snapshot.interfaces.entry(ik).or_default().bytes;
        *total = total.saturating_add(delta);
        let total = &mut snapshot.devices.entry(dk).or_default().bytes;
        *total = total.saturating_add(delta);
    }
}

fn run(mut socket: Socket, ifaces: Vec<String>, interval: u64, output: &Mutex<Arc<Snapshot>>, stop: &AtomicBool) -> anyhow::Result<()> {
    let mut ledger = Ledger::default();
    let mut snapshot = Snapshot::default();
    snapshot.status.enabled_interfaces = ifaces.clone();
    let mut addresses = owners(&ifaces)?;
    let mut bound: HashMap<Key, (Vec<Owner>, u64)> = HashMap::new();
    let mut buffer = vec![0; 256 * 1024];
    let mut sequence = 0u32;
    let mut pending: Option<Instant> = None;
    let mut next_dump = Instant::now();
    let mut baseline = true;
    let mut dump_interrupted = false;
    let mut published = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        if pending.is_none() && Instant::now() >= next_dump {
            match owners(&ifaces) {
                Ok(found) => addresses = found,
                Err(error) => log::warn!("conntrack address refresh failed: {error}"),
            }
            sequence = sequence.wrapping_add(1).max(1);
            ledger.generation += 1;
            socket.dump(sequence)?;
            pending = Some(Instant::now());
            dump_interrupted = false;
        }
        if pending.is_some_and(|since| since.elapsed() > Duration::from_secs(30)) {
            snapshot.status.lost_event_batches += 1;
            snapshot.status.error = Some("Conntrack dump timed out; socket reconnected, ended connections may be undercounted".into());
            log::warn!("conntrack dump timed out; reconnecting socket");
            socket = Socket::open()?;
            pending = None;
            next_dump = Instant::now();
            continue;
        }
        let length = match socket.receive(&mut buffer) {
            Ok(n) => n,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => continue,
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                snapshot.status.lost_event_batches += 1;
                snapshot.status.error = Some("Netlink overflow; ended connections may be undercounted".into());
                log::warn!("conntrack Netlink overflow; requesting resynchronization");
                dump_interrupted = true;
                next_dump = Instant::now();
                *output.lock().unwrap() = Arc::new(snapshot.clone());
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let mut offset = 0;
        while offset + 16 <= length {
            let data = &buffer[offset..length];
            let n = u32::from_ne_bytes(data[0..4].try_into()?) as usize;
            anyhow::ensure!(n >= 16 && n <= data.len(), "malformed netlink message");
            let kind = u16::from_ne_bytes(data[4..6].try_into()?);
            let flags = u16::from_ne_bytes(data[6..8].try_into()?);
            let seq = u32::from_ne_bytes(data[8..12].try_into()?);
            let is_dump = pending.is_some() && seq == sequence;
            if is_dump && flags & 0x10 != 0 {
                dump_interrupted = true;
            }
            match kind {
                2 => {
                    anyhow::ensure!(n >= 20, "short netlink error");
                    let errno = i32::from_ne_bytes(data[16..20].try_into()?);
                    if errno != 0 {
                        return Err(io::Error::from_raw_os_error(-errno).into());
                    }
                }
                3 if is_dump => {
                    if n >= 20 {
                        let errno = i32::from_ne_bytes(data[16..20].try_into()?);
                        anyhow::ensure!(errno == 0, "conntrack dump completion error {errno}");
                    }
                    pending = None;
                    if !dump_interrupted {
                        ledger.finish_dump();
                        bound.retain(|_, (_, seen)| *seen + 2 >= ledger.generation);
                        baseline = false;
                        snapshot.status.completed_dumps += 1;
                    }
                    next_dump = Instant::now()
                        + if dump_interrupted {
                            Duration::from_millis(200)
                        } else {
                            Duration::from_secs(interval)
                        };
                    snapshot.status.last_update_ms = crate::utils::time_utils::now_millis();
                }
                _ => {
                    if let Some(record) = decode(kind, flags, &data[16..n]) {
                        if !is_dump {
                            snapshot.status.received_events += 1;
                        }
                        process(
                            &record,
                            &addresses,
                            &mut bound,
                            &mut ledger,
                            &mut snapshot,
                            baseline && !record.created,
                        );
                    }
                }
            }
            offset += (n + 3) & !3;
        }
        // Publish once per receive batch, never once per packet/event.
        if published.elapsed() >= Duration::from_secs(1) {
            *output.lock().unwrap() = Arc::new(snapshot.clone());
            published = Instant::now();
        }
    }
    Ok(())
}

fn process(
    record: &Record,
    addresses: &HashMap<IpAddr, Owner>,
    bound: &mut HashMap<Key, (Vec<Owner>, u64)>,
    ledger: &mut Ledger,
    snapshot: &mut Snapshot,
    baseline: bool,
) {
    let entry = bound.entry(record.key.clone()).or_insert_with(|| {
        let mut found = Vec::new();
        if let Some(owner) = addresses.get(&record.key.original.src) {
            found.push(*owner);
        }
        if let Some(owner) = addresses.get(&record.key.reply.src) {
            if !found.iter().any(|old| old.ifindex == owner.ifindex && old.mac == owner.mac) {
                found.push(Owner { reverse: true, ..*owner });
            }
        }
        (found, ledger.generation)
    });
    entry.1 = ledger.generation;
    if entry.0.is_empty() {
        bound.remove(&record.key);
        return;
    }
    if record.bytes.is_none() && !record.created {
        snapshot.status.missing_counter_records += 1;
    }
    let delta = ledger.observe(record, baseline);
    let version = if record.key.original.src.is_ipv4() { 4 } else { 6 };
    for owner in &entry.0 {
        account(snapshot, *owner, version, delta);
    }
    if record.destroyed {
        bound.remove(&record.key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conntrack_wire::Tuple;

    fn sample_record() -> Record {
        let tuple = Tuple {
            src: "10.10.10.100".parse().unwrap(),
            dst: "1.1.1.1".parse().unwrap(),
            protocol: 6,
            source_port: 49199,
            destination_port: 443,
            icmp: vec![],
        };
        Record {
            key: Key {
                id: 42,
                zone: 0,
                original: tuple.clone(),
                reply: Tuple {
                    src: tuple.dst,
                    dst: "203.0.113.2".parse().unwrap(),
                    source_port: 443,
                    destination_port: 53000,
                    ..tuple
                },
            },
            bytes: Some([100, 2000]),
            destroyed: false,
            created: false,
        }
    }

    #[test]
    fn nat_owner_and_final_event_are_counted_once() {
        let mut record = sample_record();
        let owner = Owner {
            ifindex: 7,
            mac: [2, 0, 0, 0, 0, 1],
            reverse: false,
        };
        let addresses = [(record.key.original.src, owner)].into();
        let mut snapshot = Snapshot::default();
        let mut bound = HashMap::new();
        let mut ledger = Ledger::default();
        process(&record, &addresses, &mut bound, &mut ledger, &mut snapshot, false);
        record.bytes = Some([150, 3000]);
        record.destroyed = true;
        // Neighbour disappeared before DESTROY; cached ownership remains valid.
        process(&record, &HashMap::new(), &mut bound, &mut ledger, &mut snapshot, false);
        process(&record, &addresses, &mut bound, &mut ledger, &mut snapshot, false);
        let down = InterfaceTrafficKey {
            ifindex: 7,
            direction: 2,
            ip_version: 4,
            _pad: [0; 2],
        };
        assert_eq!(snapshot.interfaces[&down].bytes, 3000);
        assert_eq!(snapshot.interfaces[&InterfaceTrafficKey { direction: 1, ..down }].bytes, 150);
    }

    #[test]
    fn dnat_owner_reverses_directions() {
        let record = sample_record();
        let owner = Owner {
            ifindex: 8,
            mac: [2, 0, 0, 0, 0, 2],
            reverse: false,
        };
        let addresses = [(record.key.reply.src, owner)].into();
        let mut snapshot = Snapshot::default();
        process(
            &record,
            &addresses,
            &mut HashMap::new(),
            &mut Ledger::default(),
            &mut snapshot,
            false,
        );
        let up = InterfaceTrafficKey {
            ifindex: 8,
            direction: 1,
            ip_version: 4,
            _pad: [0; 2],
        };
        assert_eq!(snapshot.interfaces[&up].bytes, 2000);
    }

    #[test]
    #[ignore = "requires root in an isolated network namespace and nft/ip/conntrack"]
    fn netlink_namespace_accounting() {
        use std::process::Command;
        for args in [vec!["link", "set", "lo", "up"]] {
            assert!(Command::new("ip").args(args).status().unwrap().success());
        }
        std::fs::write("/proc/sys/net/netfilter/nf_conntrack_acct", "1").unwrap();
        for args in [
            vec!["add", "table", "inet", "ctprobe"],
            vec![
                "add",
                "chain",
                "inet",
                "ctprobe",
                "output",
                "{ type filter hook output priority 0; policy accept; }",
            ],
            vec![
                "add",
                "rule",
                "inet",
                "ctprobe",
                "output",
                "ct",
                "state",
                "new,established",
                "counter",
            ],
        ] {
            assert!(Command::new("nft").args(args).status().unwrap().success());
        }
        let socket = Socket::open().unwrap();
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut payload = [0; 4096];
        for _ in 0..3 {
            client.send_to(&[1; 100], server.local_addr().unwrap()).unwrap();
            let (_, peer) = server.recv_from(&mut payload).unwrap();
            server.send_to(&[2; 1000], peer).unwrap();
            client.recv_from(&mut payload).unwrap();
        }
        socket.dump(123).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut buffer = vec![0; 256 * 1024];
        let mut found = None;
        while Instant::now() < deadline && found.is_none() {
            let length = socket.receive(&mut buffer).unwrap();
            let mut offset = 0;
            while offset + 16 <= length {
                let data = &buffer[offset..length];
                let n = u32::from_ne_bytes(data[..4].try_into().unwrap()) as usize;
                assert!(n >= 16 && n <= data.len());
                let kind = u16::from_ne_bytes(data[4..6].try_into().unwrap());
                let flags = u16::from_ne_bytes(data[6..8].try_into().unwrap());
                if let Some(r) = decode(kind, flags, &data[16..n]) {
                    if r.key.original.source_port == client.local_addr().unwrap().port()
                        && r.bytes.is_some_and(|b| b[0] >= 300 && b[1] >= 3000)
                    {
                        found = Some(r);
                    }
                }
                offset += (n + 3) & !3;
            }
        }
        let record = found.expect("dump must include both byte counters and connection ID");
        assert!(
            Command::new("conntrack")
                .args(["-D", "-p", "udp", "--sport", &client.local_addr().unwrap().port().to_string()])
                .status()
                .unwrap()
                .success()
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut destroyed = false;
        while Instant::now() < deadline && !destroyed {
            let length = socket.receive(&mut buffer).unwrap();
            let mut offset = 0;
            while offset + 16 <= length {
                let data = &buffer[offset..length];
                let n = u32::from_ne_bytes(data[..4].try_into().unwrap()) as usize;
                assert!(n >= 16 && n <= data.len());
                let kind = u16::from_ne_bytes(data[4..6].try_into().unwrap());
                let flags = u16::from_ne_bytes(data[6..8].try_into().unwrap());
                if let Some(r) = decode(kind, flags, &data[16..n]) {
                    if r.destroyed && r.key == record.key {
                        assert!(r.bytes.unwrap()[1] >= record.bytes.unwrap()[1]);
                        destroyed = true;
                    }
                }
                offset += (n + 3) & !3;
            }
        }
        assert!(destroyed, "must receive final counters on DESTROY");
    }
}
