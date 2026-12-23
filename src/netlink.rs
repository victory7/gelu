//! Minimal netfilter netlink client: attribute encoding, atomic batches and dumps.
//! This is what lets gelu program the kernel directly, without the `nft` binary or libnftnl.

use std::fmt;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_CAPPED: u16 = 0x100;
const NLM_F_ACK_TLVS: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLM_F_APPEND: u16 = 0x800;
pub const NLA_F_NESTED: u16 = 0x8000;
const NLA_TYPE_MASK: u16 = 0x3fff;
const NLMSGERR_ATTR_MSG: u16 = 1;
const HDR: usize = 16;
const NFGEN: usize = 4;

/// A refusal from the kernel (or a failed socket call), with the errno kept for callers.
#[derive(Debug)]
pub struct NlError {
    pub errno: i32,
    /// What was being sent, e.g. "rule gelu:3"
    pub what: String,
    /// The kernel's own explanation, when it gives one
    pub detail: Option<String>,
}

impl NlError {
    fn os(what: &str) -> Self {
        NlError { errno: io::Error::last_os_error().raw_os_error().unwrap_or(0), what: what.into(), detail: None }
    }
}

impl fmt::Display for NlError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}: {}", self.what, io::Error::from_raw_os_error(self.errno))?;
        if let Some(d) = &self.detail {
            write!(f, " - {d}")?;
        }
        if self.errno == libc::EPERM {
            write!(f, " (run as root, e.g. `sudo gelu ...`)")?;
        }
        Ok(())
    }
}

impl std::error::Error for NlError {}

type Res<T> = Result<T, NlError>;

/// Netlink attribute (TLV) writer. nf_tables integers are big-endian.
#[derive(Clone, Default)]
pub struct Attrs(pub Vec<u8>);

impl Attrs {
    pub fn put(&mut self, t: u16, data: &[u8]) {
        let len = u16::try_from(data.len() + 4).expect("netlink attribute too large");
        self.0.extend(len.to_ne_bytes());
        self.0.extend(t.to_ne_bytes());
        self.0.extend(data);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
    }
    pub fn u32(&mut self, t: u16, v: u32) {
        self.put(t, &v.to_be_bytes());
    }
    pub fn u64(&mut self, t: u16, v: u64) {
        self.put(t, &v.to_be_bytes());
    }
    pub fn str(&mut self, t: u16, s: &str) {
        self.put(t, &[s.as_bytes(), &[0]].concat());
    }
    pub fn nest(&mut self, t: u16, f: impl FnOnce(&mut Attrs)) {
        let mut inner = Attrs::default();
        f(&mut inner);
        self.put(t | NLA_F_NESTED, &inner.0);
    }
}

/// Iterates over (type, payload); stops at malformed data.
pub fn parse(mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = u16::from_ne_bytes(b.get(..2)?.try_into().ok()?) as usize;
        let t = u16::from_ne_bytes(b.get(2..4)?.try_into().ok()?) & NLA_TYPE_MASK;
        let data = b.get(4..len)?;
        b = b.get(len.next_multiple_of(4)..).unwrap_or_default();
        Some((t, data))
    })
}

pub fn get(b: &[u8], t: u16) -> Option<&[u8]> {
    parse(b).find(|a| a.0 == t).map(|a| a.1)
}
pub fn get_u32(b: &[u8], t: u16) -> Option<u32> {
    Some(u32::from_be_bytes(get(b, t)?.try_into().ok()?))
}
pub fn get_u64(b: &[u8], t: u16) -> Option<u64> {
    Some(u64::from_be_bytes(get(b, t)?.try_into().ok()?))
}
pub fn get_str(b: &[u8], t: u16) -> Option<String> {
    get(b, t).map(cstr)
}
/// Text up to the first NUL.
pub fn cstr(b: &[u8]) -> String {
    String::from_utf8_lossy(b.split(|c| *c == 0).next().unwrap_or_default()).into_owned()
}

fn message(out: &mut Vec<u8>, ty: u16, flags: u16, seq: u32, family: u8, res_id: u16, attrs: &[u8]) {
    let len = HDR + NFGEN + attrs.len();
    out.extend((len as u32).to_ne_bytes());
    out.extend(ty.to_ne_bytes());
    out.extend((flags | NLM_F_REQUEST).to_ne_bytes());
    out.extend(seq.to_ne_bytes());
    out.extend(0u32.to_ne_bytes());
    out.extend([family, 0]);
    out.extend(res_id.to_be_bytes());
    out.extend(attrs);
    out.resize(out.len().next_multiple_of(4), 0);
}

struct Reply<'a> {
    ty: u16,
    flags: u16,
    seq: u32,
    body: &'a [u8],
}

fn replies(mut b: &[u8]) -> impl Iterator<Item = Reply<'_>> {
    std::iter::from_fn(move || {
        let u16_at = |i: usize| Some(u16::from_ne_bytes(b.get(i..i + 2)?.try_into().ok()?));
        let u32_at = |i: usize| Some(u32::from_ne_bytes(b.get(i..i + 4)?.try_into().ok()?));
        let len = u32_at(0)? as usize;
        let r = Reply { ty: u16_at(4)?, flags: u16_at(6)?, seq: u32_at(8)?, body: b.get(HDR..len)? };
        b = b.get(len.next_multiple_of(4)..).unwrap_or_default();
        Some(r)
    })
}

/// (errno, kernel's text) from an NLMSG_ERROR; errno 0 is an acknowledgement.
fn error_of(r: &Reply) -> (i32, Option<String>) {
    let errno = r.body.get(..4).map_or(libc::EPROTO, |b| -i32::from_ne_bytes(b.try_into().unwrap()));
    let mut detail = None;
    if r.flags & NLM_F_ACK_TLVS != 0 {
        // The offending header follows, plus its payload unless the reply is capped.
        let orig = r.body.get(4..8).map_or(HDR, |b| u32::from_ne_bytes(b.try_into().unwrap()) as usize);
        let skip = 4 + if r.flags & NLM_F_CAPPED != 0 { HDR } else { orig.next_multiple_of(4) };
        detail = r.body.get(skip..).and_then(|t| get_str(t, NLMSGERR_ATTR_MSG));
    }
    (errno, detail)
}

struct Socket {
    fd: OwnedFd,
    buf: Vec<u8>,
}

impl Socket {
    fn open() -> Res<Self> {
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_NETFILTER) };
        if fd < 0 {
            return Err(NlError::os("opening netfilter netlink socket"));
        }
        let s = Socket { fd: unsafe { OwnedFd::from_raw_fd(fd) }, buf: vec![0; 256 * 1024] };
        // Best effort: only improve error messages.
        s.opt(libc::SOL_NETLINK, libc::NETLINK_EXT_ACK, 1);
        s.opt(libc::SOL_NETLINK, libc::NETLINK_CAP_ACK, 1);
        Ok(s)
    }

    fn opt(&self, level: i32, name: i32, val: i32) -> bool {
        let p = (&raw const val).cast();
        unsafe { libc::setsockopt(self.fd.as_raw_fd(), level, name, p, 4) == 0 }
    }

    fn send(&self, msg: &[u8], what: &str) -> Res<()> {
        let n = unsafe { libc::send(self.fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
        if n == msg.len() as isize { Ok(()) } else { Err(NlError::os(what)) }
    }

    /// One datagram, or None if `flags` has MSG_DONTWAIT and nothing is queued.
    fn recv(&mut self, flags: i32, what: &str) -> Res<Option<&[u8]>> {
        loop {
            // MSG_TRUNC makes the kernel return the real size, so truncation is detectable.
            let n = unsafe {
                libc::recv(self.fd.as_raw_fd(), self.buf.as_mut_ptr().cast(), self.buf.len(), flags | libc::MSG_TRUNC)
            };
            if n >= 0 {
                let n = n as usize;
                if n > self.buf.len() {
                    return Err(NlError { errno: libc::EMSGSIZE, what: what.into(), detail: None });
                }
                return Ok(Some(&self.buf[..n]));
            }
            let e = NlError::os(what);
            match e.errno {
                libc::EINTR => continue,
                libc::EAGAIN => return Ok(None),
                _ => return Err(e),
            }
        }
    }
}

struct Msg {
    ty: u16,
    flags: u16,
    family: u8,
    attrs: Attrs,
    what: String,
}

/// nf_tables messages the kernel applies as one transaction: all of them or none.
#[derive(Default)]
pub struct Batch {
    msgs: Vec<Msg>,
    set_ids: u32,
}

impl Batch {
    /// `what` names the message in errors.
    pub fn push(&mut self, ty: u16, flags: u16, family: u8, what: impl Into<String>, f: impl FnOnce(&mut Attrs)) {
        let mut attrs = Attrs::default();
        f(&mut attrs);
        self.msgs.push(Msg { ty, flags, family, attrs, what: what.into() });
    }

    /// Transaction-local id used to refer to an anonymous set before the kernel names it.
    pub fn new_set_id(&mut self) -> u32 {
        self.set_ids += 1;
        self.set_ids
    }

    pub fn commit(&self) -> Res<()> {
        if self.msgs.is_empty() {
            return Ok(());
        }
        let last = self.msgs.len() as u32; // sequence numbers: 0 = begin, 1..=last = messages
        let mut out = Vec::new();
        message(&mut out, NFNL_MSG_BATCH_BEGIN, 0, 0, 0, NFNL_SUBSYS_NFTABLES, &[]);
        for (seq, m) in (1..).zip(&self.msgs) {
            let ack = if seq == last { NLM_F_ACK } else { 0 };
            message(&mut out, NFNL_SUBSYS_NFTABLES << 8 | m.ty, m.flags | ack, seq, m.family, 0, &m.attrs.0);
        }
        message(&mut out, NFNL_MSG_BATCH_END, 0, last + 1, 0, NFNL_SUBSYS_NFTABLES, &[]);

        const WHAT: &str = "applying the ruleset";
        let mut s = Socket::open()?;
        // The whole transaction must fit in one datagram.
        let need = (out.len() as i32).saturating_mul(2).max(1 << 20);
        if !s.opt(libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, need) {
            s.opt(libc::SOL_SOCKET, libc::SO_SNDBUF, need);
        }
        s.send(&out, WHAT)?;

        // The kernel processes a batch inside send(), so every reply is already queued.
        let mut acked = false;
        let mut failure = None;
        while let Some(b) = s.recv(libc::MSG_DONTWAIT, WHAT)? {
            for r in replies(b).filter(|r| r.ty == NLMSG_ERROR) {
                let (errno, detail) = error_of(&r);
                if errno == 0 {
                    acked |= r.seq == last;
                } else if failure.is_none() {
                    let what = (r.seq as usize).checked_sub(1).and_then(|i| self.msgs.get(i)).map_or(WHAT, |m| &m.what);
                    failure = Some(NlError { errno, what: what.into(), detail });
                }
            }
        }
        match failure {
            Some(e) => Err(e),
            None if acked => Ok(()),
            None => Err(NlError { errno: libc::EPROTO, what: WHAT.into(), detail: Some("no confirmation from the kernel".into()) }),
        }
    }
}

/// Lists objects: (family, attributes) of every reply.
pub fn dump(ty: u16, family: u8, what: &str, attrs: &Attrs) -> Res<Vec<(u8, Vec<u8>)>> {
    // A ruleset change during the dump makes it inconsistent: start over.
    for _ in 0..10 {
        if let Some(v) = dump_once(ty, family, what, attrs)? {
            return Ok(v);
        }
    }
    Err(NlError { errno: libc::EINTR, what: what.into(), detail: Some("the ruleset keeps changing".into()) })
}

fn dump_once(ty: u16, family: u8, what: &str, attrs: &Attrs) -> Res<Option<Vec<(u8, Vec<u8>)>>> {
    let mut s = Socket::open()?;
    let mut out = Vec::new();
    message(&mut out, NFNL_SUBSYS_NFTABLES << 8 | ty, NLM_F_DUMP, 1, family, 0, &attrs.0);
    s.send(&out, what)?;
    let mut res = Vec::new();
    let mut interrupted = false;
    loop {
        let Some(b) = s.recv(0, what)? else { continue };
        for r in replies(b) {
            interrupted |= r.flags & NLM_F_DUMP_INTR != 0;
            match r.ty {
                NLMSG_ERROR => {
                    let (errno, detail) = error_of(&r);
                    if errno == libc::EINTR || errno == libc::EAGAIN {
                        return Ok(None);
                    }
                    return Err(NlError { errno, what: what.into(), detail });
                }
                NLMSG_DONE => {
                    let status = r.body.get(..4).map_or(0, |b| i32::from_ne_bytes(b.try_into().unwrap()));
                    if status < 0 && status != -libc::EINTR {
                        return Err(NlError { errno: -status, what: what.into(), detail: None });
                    }
                    return Ok((!interrupted && status >= 0).then_some(res));
                }
                _ if r.body.len() >= NFGEN => res.push((r.body[0], r.body[NFGEN..].to_vec())),
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attrs_round_trip_with_padding() {
        let mut a = Attrs::default();
        a.str(1, "gelu");
        a.nest(2, |n| {
            n.u32(3, 7);
            n.u64(4, 9);
        });
        assert_eq!(a.0.len() % 4, 0);
        assert_eq!(get_str(&a.0, 1).as_deref(), Some("gelu"));
        let n = get(&a.0, 2).unwrap();
        assert_eq!((get_u32(n, 3), get_u64(n, 4), get_u32(n, 5)), (Some(7), Some(9), None));
    }

    #[test]
    fn malformed_attrs_stop() {
        assert_eq!(parse(&[200, 0, 1, 0, 1]).count(), 0);
        assert_eq!(parse(&[0, 0, 1, 0, 1, 1, 1, 1]).count(), 0);
    }
}
