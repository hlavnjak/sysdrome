//! Event stream for other local daemons.
//!
//! A Unix stream socket carrying one JSON object per line: a `hello`, then
//! the same records the log gets. Clients may narrow what they receive with
//! a `subscribe` line. The agent takes no commands here.
//!
//! Each client has a bounded queue and its own writer thread, so a client
//! that reads slowly or not at all loses its own oldest records (and is told
//! how many, in a `gap` record) but never holds up the agent or the others.

use std::collections::VecDeque;
use std::ffi::CString;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use sysdrome_proto::{ErrorRecord, Gap, Hello, Record, Subscribe};
pub use sysdrome_proto::PROTO_VERSION;

use crate::config::{IpcConfig, Mode};
use crate::rules::Severity;

/// Connections beyond this are closed at once.
const MAX_CLIENTS: usize = 16;
/// Longest line accepted from a client.
const MAX_REQUEST: u64 = 4096;
/// How long shutdown waits for clients to take what is queued for them.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

/// What a `subscribe` filter needs to know about an exec or crash record.
#[derive(Debug, Clone, Copy)]
pub struct ReportMeta {
    pub severity: Severity,
    pub has_connections: bool,
}

struct State {
    queue: VecDeque<Arc<str>>,
    /// Records discarded since the client was last told.
    dropped: u64,
    /// The writer has taken a record and not finished sending it.
    writing: bool,
    closed: bool,
    min_severity: Option<Severity>,
    with_connections: bool,
}

struct Client {
    stream: UnixStream,
    capacity: usize,
    state: Mutex<State>,
    wake: Condvar,
}

impl Client {
    fn lock(&self) -> MutexGuard<'_, State> {
        // A panicking client thread must not take the agent down with it.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn enqueue(&self, st: &mut State, line: Arc<str>) {
        if st.closed {
            return;
        }
        if st.queue.len() >= self.capacity {
            st.queue.pop_front();
            st.dropped += 1;
        }
        st.queue.push_back(line);
        self.wake.notify_one();
    }

    /// Queue a record, subject to the client's filter. Records that are not
    /// exec or crash reports (`meta` is `None`) always pass.
    fn offer(&self, line: &Arc<str>, meta: Option<ReportMeta>) {
        let mut st = self.lock();
        if let Some(m) = meta {
            if st.min_severity.is_some_and(|min| m.severity < min)
                || (st.with_connections && !m.has_connections)
            {
                return;
            }
        }
        self.enqueue(&mut st, Arc::clone(line));
    }

    /// Queue a protocol message addressed to this client only.
    fn tell(&self, message: Record) {
        let line = serde_json::to_string(&message).expect("protocol records serialize");
        let mut st = self.lock();
        self.enqueue(&mut st, format!("{line}\n").into());
    }

    fn tell_error(&self, message: String) {
        self.tell(Record::Error(ErrorRecord { message }));
    }

    fn close(&self) {
        self.lock().closed = true;
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
        self.wake.notify_all();
    }

    fn is_closed(&self) -> bool {
        self.lock().closed
    }

    /// Sends queued records until the client goes away.
    fn write_loop(&self) {
        let mut out = &self.stream;
        loop {
            let (gap, line) = {
                let mut st = self.lock();
                st.writing = false;
                while st.queue.is_empty() && !st.closed {
                    st = self.wake.wait(st).unwrap_or_else(|e| e.into_inner());
                }
                if st.closed {
                    return;
                }
                st.writing = true;
                let line = st.queue.pop_front().expect("queue is not empty");
                (std::mem::take(&mut st.dropped), line)
            };
            // The dropped records were older than `line`, so the notice goes first.
            let sent = if gap > 0 {
                let notice = serde_json::to_string(&Record::Gap(Gap { dropped: gap }))
                    .expect("protocol records serialize")
                    + "\n";
                out.write_all(notice.as_bytes()).and_then(|()| out.write_all(line.as_bytes()))
            } else {
                out.write_all(line.as_bytes())
            };
            if sent.is_err() {
                self.close();
                return;
            }
        }
    }

    /// Handles `subscribe` requests until the client goes away.
    fn read_loop(&self) {
        let mut reader = BufReader::new(&self.stream);
        loop {
            let mut line = String::new();
            match (&mut reader).take(MAX_REQUEST).read_line(&mut line) {
                Ok(n) if n > 0 && line.ends_with('\n') => {}
                // EOF, an error, or a line longer than we are willing to read.
                _ => break,
            }
            if line.trim().is_empty() {
                continue;
            }
            self.handle_request(&line);
        }
        self.close();
    }

    fn handle_request(&self, line: &str) {
        let request: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => return self.tell_error(format!("not JSON: {e}")),
        };
        if request.get("type").and_then(Value::as_str) != Some("subscribe") {
            return self.tell_error("the only request is \"subscribe\"".into());
        }
        // Fields this version does not know are ignored, for forward compatibility.
        match Subscribe::deserialize(&request) {
            Ok(sub) => {
                {
                    let mut st = self.lock();
                    st.min_severity = sub.min_severity;
                    st.with_connections = sub.with_connections;
                }
                // Queued behind everything already accepted for this client:
                // records after this line obey the new filter.
                self.tell(Record::Subscribed(sub));
            }
            Err(e) => self.tell_error(format!("bad subscribe: {e}")),
        }
    }
}

struct Shared {
    clients: Mutex<Vec<Arc<Client>>>,
    mode: Mutex<Mode>,
    capacity: usize,
    /// Connection events for the agent's log.
    events: Mutex<Sender<Value>>,
}

impl Shared {
    fn clients(&self) -> MutexGuard<'_, Vec<Arc<Client>>> {
        self.clients.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn log(&self, event: Value) {
        let _ = self.events.lock().unwrap_or_else(|e| e.into_inner()).send(event);
    }

    fn admit(self: &Arc<Self>, stream: UnixStream) {
        let (pid, uid) = peer_cred(&stream).unwrap_or((0, u32::MAX));
        let mut clients = self.clients();
        clients.retain(|c| !c.is_closed());
        if clients.len() >= MAX_CLIENTS {
            self.log(json!({"type": "ipc_client", "event": "rejected", "pid": pid, "uid": uid,
                            "reason": format!("{MAX_CLIENTS} clients already connected")}));
            return; // dropping the stream closes it
        }
        let client = Arc::new(Client {
            stream,
            capacity: self.capacity,
            state: Mutex::new(State {
                queue: VecDeque::new(),
                dropped: 0,
                writing: false,
                closed: false,
                min_severity: None,
                with_connections: false,
            }),
            wake: Condvar::new(),
        });
        let mode = *self.mode.lock().unwrap_or_else(|e| e.into_inner());
        client.tell(Record::Hello(Hello {
            proto: PROTO_VERSION,
            agent: env!("CARGO_PKG_VERSION").into(),
            mode,
        }));
        clients.push(Arc::clone(&client));
        drop(clients);
        self.log(json!({"type": "ipc_client", "event": "connected", "pid": pid, "uid": uid}));

        let writer = Arc::clone(&client);
        thread::spawn(move || writer.write_loop());
        let shared = Arc::clone(self);
        thread::spawn(move || {
            client.read_loop();
            shared.log(json!({"type": "ipc_client", "event": "disconnected", "pid": pid, "uid": uid}));
        });
    }
}

/// Pid and uid of the process at the other end.
fn peer_cred(stream: &UnixStream) -> Option<(i32, u32)> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred and len are valid for the sizes passed.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::addr_of_mut!(cred).cast(),
            &mut len,
        )
    };
    (rc == 0).then_some((cred.pid, cred.uid))
}

fn group_id(name: &str) -> Result<u32> {
    let cname = CString::new(name).context("group name contains a NUL byte")?;
    // SAFETY: group is plain data; zeroed is a valid initial value.
    let mut grp: libc::group = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut result: *mut libc::group = std::ptr::null_mut();
    // SAFETY: all pointers are valid for the given lengths.
    let rc = unsafe {
        libc::getgrnam_r(cname.as_ptr(), &mut grp, buf.as_mut_ptr(), buf.len(), &mut result)
    };
    if rc != 0 || result.is_null() {
        bail!("no such group {name:?}");
    }
    Ok(grp.gr_gid)
}

/// Create the listening socket: owner and group read/write, nobody else.
/// Access control is these file permissions.
fn bind(path: &Path, group: Option<&str>) -> Result<UnixListener> {
    if let Ok(md) = std::fs::symlink_metadata(path) {
        if !md.file_type().is_socket() {
            bail!("{} exists and is not a socket", path.display());
        }
        if UnixStream::connect(path).is_ok() {
            bail!("{} is in use by another process", path.display());
        }
        // Left behind by an agent that did not shut down cleanly.
        std::fs::remove_file(path).with_context(|| format!("cannot remove stale {}", path.display()))?;
    }
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    // Born private, opened up only after the group is right.
    // SAFETY: umask only changes this process's file mode mask. No other
    // thread creates files at this point in startup.
    let old = unsafe { libc::umask(0o177) };
    let listener = UnixListener::bind(path);
    unsafe { libc::umask(old) };
    let listener = listener.with_context(|| format!("cannot bind {}", path.display()))?;

    if let Some(group) = group {
        let gid = group_id(group)?;
        std::os::unix::fs::chown(path, None, Some(gid))
            .with_context(|| format!("cannot give {} to group {group:?}", path.display()))?;
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .with_context(|| format!("cannot set permissions on {}", path.display()))?;
    Ok(listener)
}

pub struct IpcServer {
    shared: Arc<Shared>,
    path: PathBuf,
    events: Receiver<Value>,
}

impl IpcServer {
    pub fn start(cfg: &IpcConfig, mode: Mode) -> Result<Self> {
        let listener = bind(&cfg.socket, cfg.group.as_deref())?;
        let (tx, events) = mpsc::channel();
        let shared = Arc::new(Shared {
            clients: Mutex::new(Vec::new()),
            mode: Mutex::new(mode),
            capacity: cfg.queue as usize,
            events: Mutex::new(tx),
        });
        let acceptor = Arc::clone(&shared);
        thread::Builder::new()
            .name("ipc-accept".into())
            .spawn(move || {
                for stream in listener.incoming().flatten() {
                    acceptor.admit(stream);
                }
            })
            .context("cannot start the IPC thread")?;
        Ok(Self { shared, path: cfg.socket.clone(), events })
    }

    /// Offer one serialized record (with its newline) to every client.
    pub fn publish(&self, line: &Arc<str>, meta: Option<ReportMeta>) {
        let mut clients = self.shared.clients();
        clients.retain(|c| !c.is_closed());
        for c in clients.iter() {
            c.offer(line, meta);
        }
    }

    /// The mode announced to clients that connect from now on.
    pub fn set_mode(&self, mode: Mode) {
        *self.shared.mode.lock().unwrap_or_else(|e| e.into_inner()) = mode;
    }

    /// Connection events since the last call, for the log.
    pub fn take_events(&self) -> Vec<Value> {
        self.events.try_iter().collect()
    }

    /// Give clients a moment to take what is queued, then disconnect them
    /// and remove the socket.
    pub fn shutdown(&self) {
        let deadline = Instant::now() + DRAIN_TIMEOUT;
        loop {
            let idle = self.shared.clients().iter().all(|c| {
                let st = c.lock();
                st.closed || (st.queue.is_empty() && !st.writing)
            });
            if idle || Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        for c in self.shared.clients().iter() {
            c.close();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static N: AtomicU32 = AtomicU32::new(0);
    /// `bind` narrows the process umask for a moment. The agent does that
    /// before it has other threads; parallel tests have to take turns.
    static BIND: Mutex<()> = Mutex::new(());

    fn start(cfg: &IpcConfig) -> Result<IpcServer> {
        let _turn = BIND.lock().unwrap_or_else(|e| e.into_inner());
        IpcServer::start(cfg, Mode::Normal)
    }

    struct Fixture {
        server: IpcServer,
        dir: PathBuf,
    }

    impl Fixture {
        fn new(queue: u32) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("sd-ipc-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
            let cfg = IpcConfig { enabled: true, socket: dir.join("s"), group: None, queue };
            Self { server: start(&cfg).unwrap(), dir }
        }

        fn connect(&self) -> BufReader<UnixStream> {
            let s = UnixStream::connect(self.dir.join("s")).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            BufReader::new(s)
        }

        /// Publish until the server has registered `n` clients.
        fn wait_clients(&self, n: usize) {
            let deadline = Instant::now() + Duration::from_secs(5);
            while self.server.shared.clients().len() < n {
                assert!(Instant::now() < deadline, "clients did not connect");
                thread::sleep(Duration::from_millis(2));
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.server.shutdown();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn recv(r: &mut BufReader<UnixStream>) -> Value {
        let mut line = String::new();
        assert!(r.read_line(&mut line).unwrap() > 0, "connection closed");
        serde_json::from_str(&line).unwrap()
    }

    fn send(r: &mut BufReader<UnixStream>, v: Value) {
        r.get_mut().write_all(format!("{v}\n").as_bytes()).unwrap();
    }

    fn record(n: u64) -> Arc<str> {
        format!("{}\n", json!({"type": "exec", "n": n})).into()
    }

    fn meta(severity: Severity, has_connections: bool) -> Option<ReportMeta> {
        Some(ReportMeta { severity, has_connections })
    }

    #[test]
    fn hello_then_records() {
        let f = Fixture::new(16);
        let mut c = f.connect();
        let hello = recv(&mut c);
        assert_eq!(hello["type"], "hello");
        assert_eq!(hello["proto"], PROTO_VERSION);
        assert_eq!(hello["mode"], "normal");

        f.wait_clients(1);
        f.server.publish(&record(1), meta(Severity::Warning, false));
        f.server.publish(&record(2), None);
        assert_eq!(recv(&mut c)["n"], 1);
        assert_eq!(recv(&mut c)["n"], 2);
    }

    #[test]
    fn subscribe_filters_exec_records_only() {
        let f = Fixture::new(16);
        let mut c = f.connect();
        recv(&mut c);
        send(&mut c, json!({"type": "subscribe", "min_severity": "critical",
                            "with_connections": true, "from_the_future": 1}));
        let ack = recv(&mut c);
        assert_eq!((ack["type"].as_str(), ack["min_severity"].as_str()), (Some("subscribed"), Some("critical")));

        f.server.publish(&record(1), meta(Severity::Warning, true));   // too mild
        f.server.publish(&record(2), meta(Severity::Critical, false)); // no connection
        f.server.publish(&record(3), meta(Severity::Critical, true));
        f.server.publish(&record(4), None);                            // not an exec record
        assert_eq!(recv(&mut c)["n"], 3);
        assert_eq!(recv(&mut c)["n"], 4);
    }

    #[test]
    fn bad_requests_get_an_error_and_change_nothing() {
        let f = Fixture::new(16);
        let mut c = f.connect();
        recv(&mut c);
        for bad in ["not json\n", "{\"type\":\"kill\"}\n", "{\"type\":\"subscribe\",\"min_severity\":\"loud\"}\n"] {
            c.get_mut().write_all(bad.as_bytes()).unwrap();
            assert_eq!(recv(&mut c)["type"], "error", "{bad}");
        }
        f.server.publish(&record(1), meta(Severity::Info, false));
        assert_eq!(recv(&mut c)["n"], 1);
    }

    #[test]
    fn slow_client_loses_oldest_and_is_told() {
        let f = Fixture::new(4);
        let mut slow = f.connect();
        let mut fast = f.connect();
        recv(&mut slow);
        recv(&mut fast);
        f.wait_clients(2);

        // Far more than the queue plus what the socket buffers can absorb,
        // while `slow` reads nothing. `fast` keeps up and must get it all.
        let big: String = "x".repeat(8 * 1024);
        const TOTAL: u64 = 400;
        for n in 0..TOTAL {
            let line: Arc<str> = format!("{}\n", json!({"type": "exec", "n": n, "pad": big})).into();
            f.server.publish(&line, None);
            assert_eq!(recv(&mut fast)["n"], n, "the fast client is unaffected");
        }

        let (mut got, mut dropped, mut last) = (0u64, 0u64, None);
        while last != Some(TOTAL - 1) {
            let v = recv(&mut slow);
            if v["type"] == "gap" {
                dropped += v["dropped"].as_u64().unwrap();
            } else {
                got += 1;
                let n = v["n"].as_u64().unwrap();
                assert!(last.is_none_or(|l| n > l), "order is kept");
                last = Some(n);
            }
        }
        assert!(dropped > 0);
        assert_eq!(got + dropped, TOTAL, "every record is delivered or accounted for");
    }

    #[test]
    fn disconnect_is_noticed() {
        let f = Fixture::new(4);
        let mut c = f.connect();
        recv(&mut c);
        f.wait_clients(1);
        drop(c);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            f.server.publish(&record(0), None); // prunes closed clients
            if f.server.shared.clients().is_empty() {
                break;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        let events: Vec<String> =
            f.server.take_events().iter().map(|e| e["event"].as_str().unwrap().to_string()).collect();
        assert!(events.contains(&"connected".to_string()), "{events:?}");
    }

    #[test]
    fn socket_is_private_and_removed_on_shutdown() {
        let f = Fixture::new(4);
        let path = f.dir.join("s");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);
        // A second server on the same path must not steal it.
        let cfg = IpcConfig { enabled: true, socket: path.clone(), group: None, queue: 4 };
        let err = start(&cfg).err().unwrap();
        assert!(format!("{err:#}").contains("in use"), "{err:#}");
        f.server.shutdown();
        assert!(!path.exists());
    }

    #[test]
    fn stale_socket_is_replaced_but_other_files_are_not() {
        let dir = std::env::temp_dir().join(format!("sd-ipc-stale-{}", std::process::id()));
        let path = dir.join("s");
        {
            let _turn = BIND.lock().unwrap_or_else(|e| e.into_inner());
            std::fs::create_dir_all(&dir).unwrap();
            drop(UnixListener::bind(&path).unwrap()); // leaves the file behind
        }
        let cfg = IpcConfig { enabled: true, socket: path.clone(), group: None, queue: 4 };
        let server = start(&cfg).unwrap();
        server.shutdown();

        std::fs::write(&path, "precious").unwrap();
        assert!(start(&cfg).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "precious");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
