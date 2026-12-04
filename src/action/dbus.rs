use std::fmt;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use thiserror::Error;

const MAX_DBUS_MESSAGE_BYTES: usize = 65_536;
const MAX_SASL_LINE_BYTES: usize = 512;

const DBUS_MSG_METHOD_CALL: u8 = 1;
const DBUS_MSG_METHOD_RETURN: u8 = 2;
const DBUS_MSG_ERROR: u8 = 3;

const HEADER_FIELD_PATH: u8 = 1;
const HEADER_FIELD_INTERFACE: u8 = 2;
const HEADER_FIELD_MEMBER: u8 = 3;
const HEADER_FIELD_ERROR_NAME: u8 = 4;
const HEADER_FIELD_REPLY_SERIAL: u8 = 5;
const HEADER_FIELD_DESTINATION: u8 = 6;
const HEADER_FIELD_SIGNATURE: u8 = 8;

/// Unix domain endpoint for a D-Bus session daemon.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum DbusAddress {
    Path(PathBuf),
    Abstract(Vec<u8>),
}

impl fmt::Display for DbusAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Path(path) => write!(formatter, "{}", path.display()),
            Self::Abstract(name) => write!(formatter, "@{}", String::from_utf8_lossy(name)),
        }
    }
}

/// Errors returned by the pure-Rust D-Bus notification client.
#[derive(Debug, Error)]
pub enum DbusError {
    #[error("I/O error communicating with D-Bus: {0}")]
    Io(#[from] io::Error),
    #[error("D-Bus peer UID mismatch: expected {expected}, got {actual}")]
    PeerUidMismatch { expected: u32, actual: u32 },
    #[error("D-Bus SASL EXTERNAL authentication rejected: {0}")]
    AuthRejected(String),
    #[error("malformed D-Bus wire message: {0}")]
    Protocol(&'static str),
    #[error("D-Bus remote error {name}: {detail}")]
    RemoteError { name: String, detail: String },
    #[error("unexpected D-Bus message type {0}")]
    UnexpectedReply(u8),
}

/// Payload fields for `org.freedesktop.Notifications.Notify`.
#[derive(Debug, Clone, Copy)]
pub struct NotificationPayload<'a> {
    pub app_name: &'a str,
    pub icon: &'a str,
    pub summary: &'a str,
    pub body: &'a str,
    pub expire_timeout_ms: i32,
}

/// Decoded inbound D-Bus v1 message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbusIncoming {
    pub endian_is_le: bool,
    pub msg_type: u8,
    pub reply_serial: Option<u32>,
    pub error_name: Option<String>,
    pub body: Vec<u8>,
}

struct DeadlineStream<'a> {
    stream: &'a mut UnixStream,
    deadline: Instant,
}

impl<'a> DeadlineStream<'a> {
    fn new(stream: &'a mut UnixStream, deadline: Instant) -> Self {
        Self { stream, deadline }
    }

    fn remaining_io(&self) -> io::Result<Duration> {
        let rem = self.deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "D-Bus deadline exceeded",
            ));
        }
        Ok(rem)
    }
}

impl Read for DeadlineStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let rem = self.remaining_io()?;
            self.stream.set_read_timeout(Some(rem))?;
            match self.stream.read(buf) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "D-Bus read timed out",
                    ));
                }
                other => return other,
            }
        }
    }
}

impl Write for DeadlineStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let rem = self.remaining_io()?;
        self.stream.set_write_timeout(Some(rem))?;
        match self.stream.write(buf) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "D-Bus write timed out",
            )),
            other => other,
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let rem = self.remaining_io()?;
        self.stream.set_write_timeout(Some(rem))?;
        self.stream.flush()
    }
}

/// Connect to `address`, verify peer UID via `SO_PEERCRED`, authenticate as `uid`, and call `Hello`.
pub fn ping_dbus_hello(
    address: &DbusAddress,
    uid: u32,
    timeout: Duration,
) -> Result<(), DbusError> {
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        DbusError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "D-Bus timeout overflow",
        ))
    })?;
    let stream = connect_and_hello(address, uid, deadline)?;
    let _ = stream.shutdown(std::net::Shutdown::Both);
    Ok(())
}

/// Send a desktop notification over D-Bus without spawning external tools.
pub fn send_dbus_notification(
    address: &DbusAddress,
    uid: u32,
    payload: &NotificationPayload<'_>,
    timeout: Duration,
) -> Result<u32, DbusError> {
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        DbusError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "D-Bus timeout overflow",
        ))
    })?;
    let mut stream = connect_and_hello(address, uid, deadline)?;
    let mut io_stream = DeadlineStream::new(&mut stream, deadline);
    let notify_msg = encode_notify(2, payload);
    io_stream.write_all(&notify_msg)?;
    io_stream.flush()?;

    let reply = wait_for_reply(&mut io_stream, 2)?;
    let id = decode_u32_slice(&reply.body, 0, reply.endian_is_le).ok_or(DbusError::Protocol(
        "missing notification ID in Notify reply",
    ))?;
    Ok(id)
}

fn connect_and_verify_peer(
    address: &DbusAddress,
    expected_uid: u32,
    deadline: Instant,
) -> Result<UnixStream, DbusError> {
    // SAFETY: `sockaddr_un` is zero-initialized before setting `sun_family` and `sun_path`.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let sun_path_offset = std::mem::offset_of!(libc::sockaddr_un, sun_path);
    let sun_path_cap = addr.sun_path.len();

    let addrlen = match address {
        DbusAddress::Path(path) => {
            let bytes = path.as_os_str().as_bytes();
            if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= sun_path_cap {
                return Err(DbusError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid D-Bus Unix socket path",
                )));
            }
            // SAFETY: `bytes.len() < sun_path_cap`, keeping trailing NUL in zeroed `sun_path`.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    addr.sun_path.as_mut_ptr().cast::<u8>(),
                    bytes.len(),
                );
            }
            (sun_path_offset + bytes.len() + 1) as libc::socklen_t
        }
        DbusAddress::Abstract(name) => {
            if name.is_empty() || name.len() + 1 > sun_path_cap {
                return Err(DbusError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid D-Bus abstract socket name",
                )));
            }
            // SAFETY: `name.len() + 1 <= sun_path_cap`; `sun_path[0]` stays 0 (abstract namespace).
            unsafe {
                std::ptr::copy_nonoverlapping(
                    name.as_ptr(),
                    addr.sun_path.as_mut_ptr().cast::<u8>().add(1),
                    name.len(),
                );
            }
            (sun_path_offset + 1 + name.len()) as libc::socklen_t
        }
    };

    // SAFETY: open non-blocking AF_UNIX stream socket with FD_CLOEXEC.
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw_fd < 0 {
        return Err(DbusError::Io(io::Error::last_os_error()));
    }
    // SAFETY: `raw_fd >= 0` is a freshly created socket descriptor owned here.
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(DbusError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "D-Bus connect deadline exceeded",
            )));
        }

        // SAFETY: `addr` and `addrlen` describe a valid `sockaddr_un`.
        let rc = unsafe {
            libc::connect(
                owned_fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                addrlen,
            )
        };
        if rc == 0 {
            break;
        }

        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EINPROGRESS | libc::EALREADY) => {
                wait_connect_writable(owned_fd.as_raw_fd(), deadline)?;
                break;
            }
            Some(libc::EISCONN) => break,
            Some(libc::EAGAIN) => {
                let rem_after = deadline.saturating_duration_since(Instant::now());
                if rem_after.is_zero() {
                    return Err(DbusError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "D-Bus connect timed out",
                    )));
                }
                std::thread::sleep(rem_after.min(Duration::from_millis(10)));
            }
            _ => return Err(DbusError::Io(err)),
        }
    }

    let stream = UnixStream::from(owned_fd);
    stream.set_nonblocking(false)?;

    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` point to valid initialized storage for `SO_PEERCRED`.
    let res = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    };
    if res != 0 {
        return Err(DbusError::Io(io::Error::last_os_error()));
    }
    if cred.uid != expected_uid {
        return Err(DbusError::PeerUidMismatch {
            expected: expected_uid,
            actual: cred.uid,
        });
    }

    Ok(stream)
}

fn wait_connect_writable(fd: libc::c_int, deadline: Instant) -> Result<(), DbusError> {
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(DbusError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "D-Bus connect deadline exceeded",
            )));
        }
        let timeout_ms = rem.as_millis().min(libc::c_int::MAX as u128).max(1) as libc::c_int;
        let mut fds = [libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        }];
        // SAFETY: `fds` points to a single initialized `pollfd`.
        let polled = unsafe { libc::poll(fds.as_mut_ptr(), 1, timeout_ms) };
        if polled < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(DbusError::Io(err));
        }
        if polled == 0 {
            return Err(DbusError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "D-Bus connect timed out",
            )));
        }
        let mut so_err: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `so_err` and `len` are valid initialized stack storage for `SO_ERROR`.
        let res = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&raw mut so_err).cast(),
                &raw mut len,
            )
        };
        if res != 0 {
            return Err(DbusError::Io(io::Error::last_os_error()));
        }
        if so_err == 0 {
            return Ok(());
        }
        return Err(DbusError::Io(io::Error::from_raw_os_error(so_err)));
    }
}

fn connect_and_hello(
    address: &DbusAddress,
    uid: u32,
    deadline: Instant,
) -> Result<UnixStream, DbusError> {
    let mut stream = connect_and_verify_peer(address, uid, deadline)?;
    {
        let mut io_stream = DeadlineStream::new(&mut stream, deadline);
        sasl_auth_external(&mut io_stream, uid)?;

        let hello_msg = encode_hello(1);
        io_stream.write_all(&hello_msg)?;
        io_stream.flush()?;

        let _ = wait_for_reply(&mut io_stream, 1)?;
    }
    Ok(stream)
}

fn wait_for_reply(stream: &mut impl Read, expected_serial: u32) -> Result<DbusIncoming, DbusError> {
    for _ in 0..64 {
        let msg = read_message(stream)?;
        if msg.reply_serial != Some(expected_serial) {
            continue;
        }
        return match msg.msg_type {
            DBUS_MSG_METHOD_RETURN => Ok(msg),
            DBUS_MSG_ERROR => {
                let name = msg
                    .error_name
                    .unwrap_or_else(|| "org.freedesktop.DBus.Error.Failed".to_owned());
                let detail = decode_error_detail(&msg.body, msg.endian_is_le);
                Err(DbusError::RemoteError { name, detail })
            }
            other => Err(DbusError::UnexpectedReply(other)),
        };
    }
    Err(DbusError::Protocol(
        "reply not received within message limit",
    ))
}

/// Authenticate on a D-Bus Unix stream using `SASL EXTERNAL` for `uid`.
pub fn sasl_auth_external<RW: Read + Write>(stream: &mut RW, uid: u32) -> Result<(), DbusError> {
    let hex_uid = encode_hex_ascii(uid.to_string().as_bytes());
    let auth_cmd = format!("\0AUTH EXTERNAL {hex_uid}\r\n");
    stream.write_all(auth_cmd.as_bytes())?;
    stream.flush()?;

    // Read byte-by-byte to avoid consuming buffered D-Bus frames past CRLF.
    let line = read_crlf_line(stream)?;
    if !line.starts_with("OK ") {
        return Err(DbusError::AuthRejected(line));
    }

    stream.write_all(b"BEGIN\r\n")?;
    stream.flush()?;
    Ok(())
}

fn read_crlf_line(stream: &mut impl Read) -> Result<String, DbusError> {
    let mut bytes = Vec::with_capacity(64);
    let mut single = [0u8; 1];

    while bytes.len() < MAX_SASL_LINE_BYTES {
        stream.read_exact(&mut single)?;
        if single[0] == b'\n' {
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
            return Ok(String::from_utf8_lossy(&bytes).into_owned());
        }
        bytes.push(single[0]);
    }

    Err(DbusError::Protocol("SASL response exceeded line limit"))
}

fn encode_hex_ascii(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Encode an `org.freedesktop.DBus.Hello` D-Bus v1 wire message.
pub fn encode_hello(serial: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    write_header_prefix(&mut buf, DBUS_MSG_METHOD_CALL, serial);

    write_header_field(&mut buf, HEADER_FIELD_PATH, b'o', "/org/freedesktop/DBus");
    write_header_field(
        &mut buf,
        HEADER_FIELD_DESTINATION,
        b's',
        "org.freedesktop.DBus",
    );
    write_header_field(
        &mut buf,
        HEADER_FIELD_INTERFACE,
        b's',
        "org.freedesktop.DBus",
    );
    write_header_field(&mut buf, HEADER_FIELD_MEMBER, b's', "Hello");

    let fields_len = (buf.len() - 16) as u32;
    buf[12..16].copy_from_slice(&fields_len.to_le_bytes());
    pad_to(&mut buf, 8);
    buf
}

/// Encode an `org.freedesktop.Notifications.Notify` D-Bus v1 wire message.
pub fn encode_notify(serial: u32, payload: &NotificationPayload<'_>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256 + payload.summary.len() + payload.body.len());
    write_header_prefix(&mut buf, DBUS_MSG_METHOD_CALL, serial);

    write_header_field(
        &mut buf,
        HEADER_FIELD_PATH,
        b'o',
        "/org/freedesktop/Notifications",
    );
    write_header_field(
        &mut buf,
        HEADER_FIELD_DESTINATION,
        b's',
        "org.freedesktop.Notifications",
    );
    write_header_field(
        &mut buf,
        HEADER_FIELD_INTERFACE,
        b's',
        "org.freedesktop.Notifications",
    );
    write_header_field(&mut buf, HEADER_FIELD_MEMBER, b's', "Notify");
    write_header_field(&mut buf, HEADER_FIELD_SIGNATURE, b'g', "susssasa{sv}i");

    let fields_len = (buf.len() - 16) as u32;
    buf[12..16].copy_from_slice(&fields_len.to_le_bytes());
    pad_to(&mut buf, 8);

    let body_start = buf.len();
    write_string(&mut buf, payload.app_name);
    write_u32(&mut buf, 0); // replaces_id
    write_string(&mut buf, payload.icon);
    write_string(&mut buf, payload.summary);
    write_string(&mut buf, payload.body);

    // `actions: as` (empty string array: 4-byte aligned 0 length).
    write_u32(&mut buf, 0);

    // `hints: a{sv}` (empty dict: 4-byte length 0 MUST be followed by 8-byte dict-entry alignment).
    write_u32(&mut buf, 0);
    pad_to(&mut buf, 8);

    write_i32(&mut buf, payload.expire_timeout_ms);

    let body_len = (buf.len() - body_start) as u32;
    buf[4..8].copy_from_slice(&body_len.to_le_bytes());
    buf
}

/// Read and decode one D-Bus v1 message from `reader`.
pub fn read_message(reader: &mut impl Read) -> Result<DbusIncoming, DbusError> {
    let mut prefix = [0u8; 16];
    reader.read_exact(&mut prefix)?;

    let endian_is_le = match prefix[0] {
        b'l' => true,
        b'B' => false,
        _ => return Err(DbusError::Protocol("unknown endianness byte")),
    };
    let msg_type = prefix[1];
    let version = prefix[3];
    if version != 1 {
        return Err(DbusError::Protocol("unsupported D-Bus protocol version"));
    }

    let body_len =
        decode_u32_array([prefix[4], prefix[5], prefix[6], prefix[7]], endian_is_le) as usize;
    let fields_len = decode_u32_array(
        [prefix[12], prefix[13], prefix[14], prefix[15]],
        endian_is_le,
    ) as usize;
    let padded_fields_len =
        align_up(fields_len, 8).ok_or(DbusError::Protocol("header fields length overflow"))?;
    if body_len > MAX_DBUS_MESSAGE_BYTES
        || padded_fields_len > MAX_DBUS_MESSAGE_BYTES
        || padded_fields_len.saturating_add(body_len) > MAX_DBUS_MESSAGE_BYTES
    {
        return Err(DbusError::Protocol("D-Bus message exceeds size limit"));
    }

    let mut hdr_tail = vec![0u8; padded_fields_len];
    reader.read_exact(&mut hdr_tail)?;

    let (reply_serial, error_name) = parse_header_fields(&hdr_tail[..fields_len], endian_is_le)?;

    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        reader.read_exact(&mut body)?;
    }

    Ok(DbusIncoming {
        endian_is_le,
        msg_type,
        reply_serial,
        error_name,
        body,
    })
}

fn parse_header_fields(
    fields: &[u8],
    endian_is_le: bool,
) -> Result<(Option<u32>, Option<String>), DbusError> {
    let mut reply_serial: Option<u32> = None;
    let mut error_name: Option<String> = None;
    let mut cursor = 0usize;

    while cursor < fields.len() {
        cursor = align_up(cursor, 8).ok_or(DbusError::Protocol("header alignment overflow"))?;
        if cursor >= fields.len() {
            break;
        }
        let code = fields[cursor];
        cursor = cursor
            .checked_add(1)
            .ok_or(DbusError::Protocol("header offset overflow"))?;

        let sig_len = *fields
            .get(cursor)
            .ok_or(DbusError::Protocol("truncated field signature len"))?
            as usize;
        cursor = cursor
            .checked_add(1)
            .ok_or(DbusError::Protocol("header offset overflow"))?;
        let sig_end = cursor
            .checked_add(sig_len)
            .ok_or(DbusError::Protocol("signature length overflow"))?;
        let sig = fields
            .get(cursor..sig_end)
            .ok_or(DbusError::Protocol("truncated field signature"))?;
        if fields.get(sig_end) != Some(&0) {
            return Err(DbusError::Protocol("missing signature NUL terminator"));
        }
        cursor = sig_end
            .checked_add(1)
            .ok_or(DbusError::Protocol("header offset overflow"))?;

        match sig {
            b"o" | b"s" => {
                cursor =
                    align_up(cursor, 4).ok_or(DbusError::Protocol("header alignment overflow"))?;
                let str_len = decode_u32_slice(fields, cursor, endian_is_le)
                    .ok_or(DbusError::Protocol("truncated string length"))?
                    as usize;
                cursor = cursor
                    .checked_add(4)
                    .ok_or(DbusError::Protocol("header offset overflow"))?;
                let str_end = cursor
                    .checked_add(str_len)
                    .ok_or(DbusError::Protocol("string length overflow"))?;
                let bytes = fields
                    .get(cursor..str_end)
                    .ok_or(DbusError::Protocol("truncated string payload"))?;
                if fields.get(str_end) != Some(&0) {
                    return Err(DbusError::Protocol("missing string NUL terminator"));
                }
                if code == HEADER_FIELD_ERROR_NAME {
                    error_name = Some(String::from_utf8_lossy(bytes).into_owned());
                }
                cursor = str_end
                    .checked_add(1)
                    .ok_or(DbusError::Protocol("header offset overflow"))?;
            }
            b"u" => {
                cursor =
                    align_up(cursor, 4).ok_or(DbusError::Protocol("header alignment overflow"))?;
                let val = decode_u32_slice(fields, cursor, endian_is_le)
                    .ok_or(DbusError::Protocol("truncated u32 header field"))?;
                if code == HEADER_FIELD_REPLY_SERIAL {
                    reply_serial = Some(val);
                }
                cursor = cursor
                    .checked_add(4)
                    .ok_or(DbusError::Protocol("header offset overflow"))?;
            }
            b"i" | b"b" => {
                cursor = align_up(cursor, 4)
                    .and_then(|pos| pos.checked_add(4))
                    .ok_or(DbusError::Protocol("header offset overflow"))?;
            }
            b"x" | b"t" | b"d" => {
                cursor = align_up(cursor, 8)
                    .and_then(|pos| pos.checked_add(8))
                    .ok_or(DbusError::Protocol("header offset overflow"))?;
            }
            b"n" | b"q" => {
                cursor = align_up(cursor, 2)
                    .and_then(|pos| pos.checked_add(2))
                    .ok_or(DbusError::Protocol("header offset overflow"))?;
            }
            b"y" => {
                cursor = cursor
                    .checked_add(1)
                    .ok_or(DbusError::Protocol("header offset overflow"))?;
            }
            b"g" => {
                let len = *fields
                    .get(cursor)
                    .ok_or(DbusError::Protocol("truncated signature field"))?
                    as usize;
                let sig_start = cursor
                    .checked_add(1)
                    .ok_or(DbusError::Protocol("header offset overflow"))?;
                let sig_end = sig_start
                    .checked_add(len)
                    .ok_or(DbusError::Protocol("signature length overflow"))?;
                if fields.get(sig_end) != Some(&0) {
                    return Err(DbusError::Protocol("missing signature NUL terminator"));
                }
                cursor = sig_end
                    .checked_add(1)
                    .ok_or(DbusError::Protocol("header offset overflow"))?;
            }
            _ => return Err(DbusError::Protocol("unsupported header variant signature")),
        }

        if cursor > fields.len() {
            return Err(DbusError::Protocol("header field overran array bounds"));
        }
    }

    Ok((reply_serial, error_name))
}

fn decode_error_detail(body: &[u8], endian_is_le: bool) -> String {
    let Some(len) = decode_u32_slice(body, 0, endian_is_le) else {
        return String::new();
    };
    let end = 4usize.saturating_add(len as usize);
    body.get(4..end)
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        .unwrap_or_default()
}

fn write_header_prefix(buf: &mut Vec<u8>, msg_type: u8, serial: u32) {
    buf.push(b'l');
    buf.push(msg_type);
    buf.push(0); // flags
    buf.push(1); // D-Bus protocol v1
    buf.extend_from_slice(&0u32.to_le_bytes()); // body_len placeholder
    buf.extend_from_slice(&serial.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // fields_len placeholder
}

fn write_header_field(buf: &mut Vec<u8>, code: u8, sig_type: u8, value: &str) {
    pad_to(buf, 8);
    buf.push(code);
    buf.push(1);
    buf.push(sig_type);
    buf.push(0);
    if sig_type == b'g' {
        write_signature(buf, value);
    } else {
        write_string(buf, value);
    }
}

fn write_u32(buf: &mut Vec<u8>, val: u32) {
    pad_to(buf, 4);
    buf.extend_from_slice(&val.to_le_bytes());
}

fn write_i32(buf: &mut Vec<u8>, val: i32) {
    pad_to(buf, 4);
    buf.extend_from_slice(&val.to_le_bytes());
}

fn write_string(buf: &mut Vec<u8>, value: &str) {
    pad_to(buf, 4);
    let bytes = value.as_bytes();
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    if bytes.contains(&0) {
        for &byte in bytes {
            buf.push(if byte == 0 { b' ' } else { byte });
        }
    } else {
        buf.extend_from_slice(bytes);
    }
    buf.push(0);
}

fn write_signature(buf: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    buf.push(bytes.len() as u8);
    buf.extend_from_slice(bytes);
    buf.push(0);
}

fn pad_to(buf: &mut Vec<u8>, align: usize) {
    let rem = buf.len() % align;
    if rem != 0 {
        buf.resize(buf.len() + (align - rem), 0);
    }
}

fn align_up(offset: usize, align: usize) -> Option<usize> {
    let rem = offset % align;
    if rem == 0 {
        Some(offset)
    } else {
        offset.checked_add(align - rem)
    }
}

fn decode_u32_array(bytes: [u8; 4], endian_is_le: bool) -> u32 {
    if endian_is_le {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    }
}

fn decode_u32_slice(slice: &[u8], offset: usize, endian_is_le: bool) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let chunk = slice.get(offset..end)?;
    let arr: [u8; 4] = chunk.try_into().ok()?;
    Some(decode_u32_array(arr, endian_is_le))
}
