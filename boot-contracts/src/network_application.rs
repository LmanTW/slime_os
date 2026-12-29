//! Exact application bindings, bounded listener authority, declared TCP
//! socket options and declared socket buffer sizes.
//!
//! A loopback listener admits one declared local client holder, or two when its
//! admitted-peer kind is [`PEER_HOLDERS`]; an external listener admits one exact
//! remote IPv4 address. None is a wildcard, and
//! an external listener's local address is checked against the service's
//! declared interface where that declaration is visible, not here. Every row
//! declares the TCP options the service applies to each socket it opens or
//! accepts for that holder, including the size of its receive and transmit
//! buffers; no request can select or change them.

pub use crate::network_destination::holder_identity;
include!("generated/network_application_v5.rs");

pub const MAX_BYTES: usize = HEADER_BYTES + MAX_APPLICATIONS * ENTRY_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    Truncated,
    BadMagic,
    UnsupportedVersion,
    UnknownRequiredFlags,
    BadBounds,
    BadOrder,
    InvalidEntry,
    Impossible,
    InvalidPeer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Listener,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    External,
    Loopback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Application<'a> {
    pub holder_identity: [u8; 32],
    pub control_binding: &'a [u8],
    pub provision_binding: &'a [u8],
    pub supervision_binding: &'a [u8],
    pub request_notification: &'a [u8],
    pub completion_notification: &'a [u8],
    pub allowed_peer_identity: [u8; 32],
    /// The second local client holder a loopback listener of kind [`PEER_HOLDERS`] admits; zero for every other row.
    pub second_peer_identity: [u8; 32],
    /// The admitted-peer kind the row declares: [`PEER_NONE`], [`PEER_HOLDER`], [`PEER_IPV4`] or [`PEER_HOLDERS`].
    pub peer_kind: u8,
    /// The one remote address an external listener admits; zero otherwise.
    pub admitted_peer_ipv4: [u8; 4],
    pub local_ipv4: [u8; 4],
    pub local_port: u16,
    pub rights: u16,
    pub role: Role,
    pub backend: Backend,
    pub backlog: u32,
    pub accepted_socket_limit: u32,
    pub byte_budget: u32,
    pub timer_budget: u32,
    pub queue_depth: u32,
    pub retry_limit: u32,
    pub reconnect_limit: u32,
    pub options: SocketOptions,
}

/// The TCP options one row declares. Keep-alive zero means off; the idle
/// timeout aborts a connection that hears nothing from its peer for that long
/// while it has unacknowledged data or keep-alive on. The buffer sizes are
/// each a power of two from [`MIN_BUFFER_BYTES`] to [`MAX_BUFFER_BYTES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketOptions {
    pub keepalive_ms: u32,
    pub idle_timeout_ms: u32,
    pub hop_limit: u8,
    pub nagle: bool,
    pub rx_buffer_bytes: u32,
    pub tx_buffer_bytes: u32,
}

impl SocketOptions {
    /// The bytes one socket of this row reserves: both of its buffers.
    pub const fn socket_bytes(&self) -> u32 {
        self.rx_buffer_bytes + self.tx_buffer_bytes
    }
}

/// Whether `bytes` is a buffer size this format admits.
pub const fn valid_buffer_bytes(bytes: u32) -> bool {
    bytes.is_power_of_two() && bytes >= MIN_BUFFER_BYTES && bytes <= MAX_BUFFER_BYTES
}

#[derive(Debug, Clone, Copy)]
pub struct NetworkApplications<'a> {
    bytes: &'a [u8],
    application_count: usize,
}

impl<'a> NetworkApplications<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self, DecodeError> {
        if bytes.len() < HEADER_BYTES || bytes.len() > MAX_BYTES {
            return Err(DecodeError::Truncated);
        }
        if bytes[OFF_HEADER_MAGIC..OFF_HEADER_MAGIC_END] != MAGIC {
            return Err(DecodeError::BadMagic);
        }
        if u32_at(bytes, OFF_HEADER_FORMAT_VERSION) != FORMAT_VERSION
            || u32_at(bytes, OFF_HEADER_HEADER_SIZE) as usize != HEADER_BYTES
        {
            return Err(DecodeError::UnsupportedVersion);
        }
        if bytes[OFF_HEADER_REQUIRED_FLAGS..OFF_HEADER_REQUIRED_FLAGS_END]
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(DecodeError::UnknownRequiredFlags);
        }
        let count = u32_at(bytes, OFF_HEADER_APPLICATION_COUNT) as usize;
        if count > MAX_APPLICATIONS
            || bytes.len() != HEADER_BYTES + count * ENTRY_BYTES
            || u32_at(bytes, OFF_HEADER_TOTAL_LEN) as usize != bytes.len()
        {
            return Err(DecodeError::BadBounds);
        }
        let table = Self {
            bytes,
            application_count: count,
        };
        let mut previous = None;
        for index in 0..count {
            let entry = decode_entry(table.entry_bytes(index).ok_or(DecodeError::Truncated)?)?;
            if previous.is_some_and(|holder| entry.holder_identity <= holder) {
                return Err(DecodeError::BadOrder);
            }
            previous = Some(entry.holder_identity);
        }
        for index in 0..count {
            let entry = table.application(index).ok_or(DecodeError::Truncated)?;
            if entry.role == Role::Listener && entry.backend == Backend::Loopback {
                for identity in [entry.allowed_peer_identity, entry.second_peer_identity] {
                    // The second identity is zero for a row of one peer, and then there is nothing to look up.
                    if identity == [0; 32] {
                        continue;
                    }
                    let peer = table.by_holder(&identity).ok_or(DecodeError::InvalidPeer)?;
                    if peer.role != Role::Client || peer.backend != Backend::Loopback {
                        return Err(DecodeError::InvalidPeer);
                    }
                }
            }
            if entry.role == Role::Listener
                && (0..index)
                    .filter_map(|prior| table.application(prior))
                    .any(|prior| {
                        prior.role == Role::Listener
                            && prior.local_ipv4 == entry.local_ipv4
                            && prior.local_port == entry.local_port
                    })
            {
                return Err(DecodeError::InvalidEntry);
            }
        }
        Ok(table)
    }

    pub const fn application_count(&self) -> usize {
        self.application_count
    }
    pub fn application(&self, index: usize) -> Option<Application<'a>> {
        self.entry_bytes(index)
            .map(|bytes| decode_entry(bytes).expect("validated network application"))
    }
    pub fn entry_bytes(&self, index: usize) -> Option<&'a [u8]> {
        if index >= self.application_count {
            return None;
        }
        let offset = HEADER_BYTES + index * ENTRY_BYTES;
        self.bytes.get(offset..offset + ENTRY_BYTES)
    }
    pub fn by_holder(&self, holder: &[u8; 32]) -> Option<Application<'a>> {
        (0..self.application_count)
            .filter_map(|index| self.application(index))
            .find(|entry| entry.holder_identity == *holder)
    }
}

fn decode_entry(bytes: &[u8]) -> Result<Application<'_>, DecodeError> {
    let role = match bytes[OFF_ENTRY_ROLE] {
        ROLE_CLIENT => Role::Client,
        ROLE_LISTENER => Role::Listener,
        _ => return Err(DecodeError::InvalidEntry),
    };
    let backend = match bytes[OFF_ENTRY_BACKEND] {
        BACKEND_EXTERNAL => Backend::External,
        BACKEND_LOOPBACK => Backend::Loopback,
        _ => return Err(DecodeError::InvalidEntry),
    };
    let peer_kind = bytes[OFF_ENTRY_PEER_KIND];
    if bytes[OFF_ENTRY_RESERVED0..OFF_ENTRY_RESERVED0_END]
        .iter()
        .any(|byte| *byte != 0)
        || bytes[OFF_ENTRY_RESERVED..OFF_ENTRY_RESERVED_END]
            .iter()
            .any(|byte| *byte != 0)
    {
        return Err(DecodeError::InvalidEntry);
    }
    let entry = Application {
        holder_identity: bytes[OFF_ENTRY_HOLDER_IDENTITY..OFF_ENTRY_HOLDER_IDENTITY_END]
            .try_into()
            .unwrap(),
        control_binding: binding(
            &bytes[OFF_ENTRY_CONTROL_BINDING..OFF_ENTRY_CONTROL_BINDING_END],
            true,
        )?,
        provision_binding: binding(
            &bytes[OFF_ENTRY_PROVISION_BINDING..OFF_ENTRY_PROVISION_BINDING_END],
            true,
        )?,
        supervision_binding: binding(
            &bytes[OFF_ENTRY_SUPERVISION_BINDING..OFF_ENTRY_SUPERVISION_BINDING_END],
            false,
        )?,
        request_notification: binding(
            &bytes[OFF_ENTRY_REQUEST_NOTIFICATION..OFF_ENTRY_REQUEST_NOTIFICATION_END],
            false,
        )?,
        completion_notification: binding(
            &bytes[OFF_ENTRY_COMPLETION_NOTIFICATION..OFF_ENTRY_COMPLETION_NOTIFICATION_END],
            false,
        )?,
        allowed_peer_identity: bytes
            [OFF_ENTRY_ALLOWED_PEER_IDENTITY..OFF_ENTRY_ALLOWED_PEER_IDENTITY_END]
            .try_into()
            .unwrap(),
        second_peer_identity: bytes
            [OFF_ENTRY_SECOND_PEER_IDENTITY..OFF_ENTRY_SECOND_PEER_IDENTITY_END]
            .try_into()
            .unwrap(),
        peer_kind,
        admitted_peer_ipv4: bytes[OFF_ENTRY_ADMITTED_PEER_IPV4..OFF_ENTRY_ADMITTED_PEER_IPV4_END]
            .try_into()
            .unwrap(),
        local_ipv4: bytes[OFF_ENTRY_LOCAL_IPV4..OFF_ENTRY_LOCAL_IPV4_END]
            .try_into()
            .unwrap(),
        local_port: u16_at(bytes, OFF_ENTRY_LOCAL_PORT),
        rights: u16_at(bytes, OFF_ENTRY_RIGHTS),
        role,
        backend,
        backlog: u32_at(bytes, OFF_ENTRY_BACKLOG),
        accepted_socket_limit: u32_at(bytes, OFF_ENTRY_ACCEPTED_SOCKET_LIMIT),
        byte_budget: u32_at(bytes, OFF_ENTRY_BYTE_BUDGET),
        timer_budget: u32_at(bytes, OFF_ENTRY_TIMER_BUDGET),
        queue_depth: u32_at(bytes, OFF_ENTRY_QUEUE_DEPTH),
        retry_limit: u32_at(bytes, OFF_ENTRY_RETRY_LIMIT),
        reconnect_limit: u32_at(bytes, OFF_ENTRY_RECONNECT_LIMIT),
        options: SocketOptions {
            keepalive_ms: u32_at(bytes, OFF_ENTRY_KEEPALIVE_MS),
            idle_timeout_ms: u32_at(bytes, OFF_ENTRY_IDLE_TIMEOUT_MS),
            hop_limit: bytes[OFF_ENTRY_HOP_LIMIT],
            nagle: bytes[OFF_ENTRY_NAGLE] == 1,
            rx_buffer_bytes: u32_at(bytes, OFF_ENTRY_RX_BUFFER_BYTES),
            tx_buffer_bytes: u32_at(bytes, OFF_ENTRY_TX_BUFFER_BYTES),
        },
    };
    let options = entry.options;
    if bytes[OFF_ENTRY_NAGLE] > 1
        || (options.keepalive_ms != 0
            && !(MIN_KEEPALIVE_MS..=MAX_KEEPALIVE_MS).contains(&options.keepalive_ms))
        || !(MIN_IDLE_TIMEOUT_MS..=MAX_IDLE_TIMEOUT_MS).contains(&options.idle_timeout_ms)
        || !(MIN_HOP_LIMIT..=MAX_HOP_LIMIT).contains(&options.hop_limit)
        || !valid_buffer_bytes(options.rx_buffer_bytes)
        || !valid_buffer_bytes(options.tx_buffer_bytes)
    {
        return Err(DecodeError::Impossible);
    }
    if entry.holder_identity == [0; 32]
        || entry.control_binding == entry.provision_binding
        || entry.request_notification.is_empty() != entry.completion_notification.is_empty()
        || (!entry.request_notification.is_empty()
            && entry.request_notification == entry.completion_notification)
        || entry.rights & !KNOWN_RIGHTS != 0
    {
        return Err(DecodeError::InvalidEntry);
    }
    match role {
        Role::Client => {
            if peer_kind != PEER_NONE
                || entry.local_ipv4 != [0; 4]
                || entry.local_port != 0
                || entry.allowed_peer_identity != [0; 32]
                || entry.second_peer_identity != [0; 32]
                || entry.admitted_peer_ipv4 != [0; 4]
                || entry.rights != 0
                || entry.backlog != 0
                || entry.accepted_socket_limit != 0
                || entry.byte_budget != 0
                || entry.timer_budget != 0
                || entry.queue_depth != 0
                || entry.retry_limit != 0
                || entry.reconnect_limit != 0
            {
                return Err(DecodeError::InvalidEntry);
            }
        }
        Role::Listener => {
            let peer_valid = match backend {
                Backend::Loopback => {
                    let first = entry.allowed_peer_identity != [0; 32]
                        && entry.allowed_peer_identity != entry.holder_identity;
                    // One peer keeps its second identity zero. Two peers name a second that is nonzero, is not the row's own
                    // holder and is not the first, and the row has room for a socket for each.
                    let second = match peer_kind {
                        PEER_HOLDER => entry.second_peer_identity == [0; 32],
                        PEER_HOLDERS => {
                            entry.second_peer_identity != [0; 32]
                                && entry.second_peer_identity != entry.holder_identity
                                && entry.second_peer_identity != entry.allowed_peer_identity
                                && entry.accepted_socket_limit >= 2
                        }
                        _ => false,
                    };
                    first
                        && second
                        && entry.local_ipv4 == [127, 0, 0, 1]
                        && entry.admitted_peer_ipv4 == [0; 4]
                }
                Backend::External => {
                    peer_kind == PEER_IPV4
                        && entry.second_peer_identity == [0; 32]
                        && unicast_host(entry.local_ipv4)
                        && unicast_host(entry.admitted_peer_ipv4)
                        && entry.admitted_peer_ipv4 != entry.local_ipv4
                        && entry.allowed_peer_identity == [0; 32]
                }
            };
            if !peer_valid || entry.local_port == 0 || entry.rights & RIGHT_LISTEN == 0 {
                return Err(DecodeError::InvalidEntry);
            }
            if entry.backlog != 1
                || entry.accepted_socket_limit == 0
                || entry.accepted_socket_limit > MAX_ACCEPTED_SOCKETS
                || entry.backlog > entry.accepted_socket_limit
                || entry.byte_budget > MAX_BYTE_BUDGET
                || entry.byte_budget < options.socket_bytes() * entry.accepted_socket_limit
                || entry.timer_budget == 0
                || entry.timer_budget > MAX_TIMER_BUDGET
                || !(MIN_QUEUE_DEPTH..=MAX_QUEUE_DEPTH).contains(&entry.queue_depth)
                || !entry.queue_depth.is_power_of_two()
                || entry.retry_limit > MAX_RETRY_LIMIT
                || entry.reconnect_limit > MAX_RECONNECT_LIMIT
            {
                return Err(DecodeError::Impossible);
            }
        }
    }
    Ok(entry)
}

/// An exact host address: not unspecified, loopback, multicast, reserved or
/// limited broadcast.
pub const fn unicast_host(address: [u8; 4]) -> bool {
    address[0] != 0 && address[0] != 127 && address[0] < 224
}

fn binding(bytes: &[u8], required: bool) -> Result<&[u8], DecodeError> {
    let length = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    if (required && length == 0)
        || bytes[length..].iter().any(|byte| *byte != 0)
        || !bytes[..length].iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(*byte, b'-' | b'_')
        })
    {
        return Err(DecodeError::InvalidEntry);
    }
    Ok(&bytes[..length])
}
fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}
fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn put32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn name(bytes: &mut [u8], offset: usize, value: &[u8]) {
        bytes[offset..offset + value.len()].copy_from_slice(value);
    }
    fn client(holder: u8, backend: u8) -> [u8; ENTRY_BYTES] {
        let mut bytes = [0; ENTRY_BYTES];
        bytes[OFF_ENTRY_HOLDER_IDENTITY..OFF_ENTRY_HOLDER_IDENTITY_END].fill(holder);
        name(&mut bytes, OFF_ENTRY_CONTROL_BINDING, b"client-control");
        name(&mut bytes, OFF_ENTRY_PROVISION_BINDING, b"client-provision");
        bytes[OFF_ENTRY_ROLE] = ROLE_CLIENT;
        bytes[OFF_ENTRY_BACKEND] = backend;
        put32(&mut bytes, OFF_ENTRY_IDLE_TIMEOUT_MS, 10_000);
        bytes[OFF_ENTRY_HOP_LIMIT] = 64;
        bytes[OFF_ENTRY_NAGLE] = 1;
        put32(&mut bytes, OFF_ENTRY_RX_BUFFER_BYTES, MIN_BUFFER_BYTES);
        put32(&mut bytes, OFF_ENTRY_TX_BUFFER_BYTES, MIN_BUFFER_BYTES);
        bytes
    }
    fn listener() -> [u8; ENTRY_BYTES] {
        let mut bytes = client(2, BACKEND_LOOPBACK);
        bytes[OFF_ENTRY_ROLE] = ROLE_LISTENER;
        bytes[OFF_ENTRY_PEER_KIND] = PEER_HOLDER;
        bytes[OFF_ENTRY_ALLOWED_PEER_IDENTITY..OFF_ENTRY_ALLOWED_PEER_IDENTITY_END].fill(1);
        bytes[OFF_ENTRY_LOCAL_IPV4..OFF_ENTRY_LOCAL_IPV4_END].copy_from_slice(&[127, 0, 0, 1]);
        bytes[OFF_ENTRY_LOCAL_PORT..OFF_ENTRY_LOCAL_PORT_END]
            .copy_from_slice(&8080u16.to_le_bytes());
        bytes[OFF_ENTRY_RIGHTS..OFF_ENTRY_RIGHTS_END]
            .copy_from_slice(&(RIGHT_LISTEN | RIGHT_SEND | RIGHT_RECV).to_le_bytes());
        for (offset, value) in [
            (OFF_ENTRY_BACKLOG, 1),
            (OFF_ENTRY_ACCEPTED_SOCKET_LIMIT, 1),
            (OFF_ENTRY_BYTE_BUDGET, 4096),
            (OFF_ENTRY_TIMER_BUDGET, 1),
            (OFF_ENTRY_QUEUE_DEPTH, 4),
        ] {
            put32(&mut bytes, offset, value);
        }
        bytes
    }
    fn external_listener() -> [u8; ENTRY_BYTES] {
        let mut bytes = listener();
        bytes[OFF_ENTRY_BACKEND] = BACKEND_EXTERNAL;
        bytes[OFF_ENTRY_PEER_KIND] = PEER_IPV4;
        bytes[OFF_ENTRY_ALLOWED_PEER_IDENTITY..OFF_ENTRY_ALLOWED_PEER_IDENTITY_END].fill(0);
        bytes[OFF_ENTRY_LOCAL_IPV4..OFF_ENTRY_LOCAL_IPV4_END].copy_from_slice(&[10, 0, 0, 1]);
        bytes[OFF_ENTRY_ADMITTED_PEER_IPV4..OFF_ENTRY_ADMITTED_PEER_IPV4_END]
            .copy_from_slice(&[10, 0, 0, 2]);
        bytes
    }
    fn object(entries: &[[u8; ENTRY_BYTES]]) -> Vec<u8> {
        let mut bytes = std::vec![0; HEADER_BYTES];
        bytes[OFF_HEADER_MAGIC..OFF_HEADER_MAGIC_END].copy_from_slice(&MAGIC);
        put32(&mut bytes, OFF_HEADER_FORMAT_VERSION, FORMAT_VERSION);
        put32(&mut bytes, OFF_HEADER_HEADER_SIZE, HEADER_BYTES as u32);
        put32(
            &mut bytes,
            OFF_HEADER_APPLICATION_COUNT,
            entries.len() as u32,
        );
        put32(
            &mut bytes,
            OFF_HEADER_TOTAL_LEN,
            (HEADER_BYTES + entries.len() * ENTRY_BYTES) as u32,
        );
        for entry in entries {
            bytes.extend_from_slice(entry);
        }
        bytes
    }
    #[test]
    fn exact_client_and_listener_are_decoded_with_shared_holder_identity_domain() {
        assert_eq!(INCARNATION_PARAMETER_KEY, 1);
        assert_eq!(
            holder_identity("app"),
            crate::network_destination::holder_identity("app")
        );
        let bytes = object(&[client(1, BACKEND_LOOPBACK), listener()]);
        let table = NetworkApplications::decode(&bytes).unwrap();
        assert_eq!(table.application_count(), 2);
        let listener = table.by_holder(&[2; 32]).unwrap();
        assert_eq!(listener.role, Role::Listener);
        assert_eq!(listener.local_port, 8080);
        assert_eq!(listener.allowed_peer_identity, [1; 32]);
        assert_eq!(listener.control_binding, b"client-control");
        assert_eq!(table.entry_bytes(1).unwrap().len(), ENTRY_BYTES);
        assert!(table.entry_bytes(2).is_none());
        assert!(table.application(2).is_none());
        assert!(table.by_holder(&[3; 32]).is_none());
        assert!(NetworkApplications::decode(&object(&[])).is_ok());
        assert!(NetworkApplications::decode(&object(&[client(1, BACKEND_EXTERNAL)])).is_ok());
    }
    #[test]
    fn header_bounds_versions_flags_and_order_are_checked() {
        let valid = object(&[client(1, BACKEND_EXTERNAL)]);
        assert_eq!(
            NetworkApplications::decode(&valid[..HEADER_BYTES - 1]).err(),
            Some(DecodeError::Truncated)
        );
        for (offset, value, expected) in [
            (
                OFF_HEADER_FORMAT_VERSION,
                1,
                DecodeError::UnsupportedVersion,
            ),
            (OFF_HEADER_HEADER_SIZE, 0, DecodeError::UnsupportedVersion),
            (OFF_HEADER_APPLICATION_COUNT, 5, DecodeError::BadBounds),
            (OFF_HEADER_TOTAL_LEN, 0, DecodeError::BadBounds),
        ] {
            let mut bytes = valid.clone();
            put32(&mut bytes, offset, value);
            assert_eq!(NetworkApplications::decode(&bytes).err(), Some(expected));
        }
        for (offset, expected) in [
            (OFF_HEADER_MAGIC, DecodeError::BadMagic),
            (OFF_HEADER_REQUIRED_FLAGS, DecodeError::UnknownRequiredFlags),
        ] {
            let mut bytes = valid.clone();
            bytes[offset] ^= 1;
            assert_eq!(NetworkApplications::decode(&bytes).err(), Some(expected));
        }
        let mut trailing = valid.clone();
        trailing.push(0);
        assert_eq!(
            NetworkApplications::decode(&trailing).err(),
            Some(DecodeError::BadBounds)
        );
        for entries in [
            [client(1, BACKEND_EXTERNAL); 2],
            [client(2, BACKEND_EXTERNAL), client(1, BACKEND_EXTERNAL)],
        ] {
            assert_eq!(
                NetworkApplications::decode(&object(&entries)).err(),
                Some(DecodeError::BadOrder)
            );
        }
        assert_eq!(
            NetworkApplications::decode(&object(
                &[client(1, BACKEND_EXTERNAL); MAX_APPLICATIONS + 1]
            ))
            .err(),
            Some(DecodeError::Truncated)
        );
    }
    #[test]
    fn malformed_names_discriminants_reserved_and_client_authority_are_rejected() {
        let valid = client(1, BACKEND_EXTERNAL);
        for offset in [
            OFF_ENTRY_ROLE,
            OFF_ENTRY_BACKEND,
            OFF_ENTRY_PEER_KIND,
            OFF_ENTRY_RESERVED0,
            OFF_ENTRY_RESERVED,
            OFF_ENTRY_ADMITTED_PEER_IPV4,
            OFF_ENTRY_RIGHTS,
            OFF_ENTRY_LOCAL_IPV4,
            OFF_ENTRY_LOCAL_PORT,
            OFF_ENTRY_ALLOWED_PEER_IDENTITY,
            OFF_ENTRY_BACKLOG,
            OFF_ENTRY_ACCEPTED_SOCKET_LIMIT,
            OFF_ENTRY_BYTE_BUDGET,
            OFF_ENTRY_TIMER_BUDGET,
            OFF_ENTRY_QUEUE_DEPTH,
            OFF_ENTRY_RETRY_LIMIT,
            OFF_ENTRY_RECONNECT_LIMIT,
        ] {
            let mut entry = valid;
            entry[offset] = 255;
            assert!(
                NetworkApplications::decode(&object(&[entry])).is_err(),
                "offset={offset}"
            );
        }
        for value in [b'!', b'A', 255] {
            let mut entry = valid;
            entry[OFF_ENTRY_CONTROL_BINDING] = value;
            assert!(NetworkApplications::decode(&object(&[entry])).is_err());
        }
        let mut zero = valid;
        zero[OFF_ENTRY_HOLDER_IDENTITY..OFF_ENTRY_HOLDER_IDENTITY_END].fill(0);
        assert!(NetworkApplications::decode(&object(&[zero])).is_err());
        for offset in [OFF_ENTRY_CONTROL_BINDING, OFF_ENTRY_PROVISION_BINDING] {
            let mut entry = valid;
            entry[offset..offset + BINDING_BYTES].fill(0);
            assert!(NetworkApplications::decode(&object(&[entry])).is_err());
        }
        let mut padded = valid;
        padded[OFF_ENTRY_CONTROL_BINDING_END - 1] = b'x';
        assert!(NetworkApplications::decode(&object(&[padded])).is_err());
        let mut equal = valid;
        equal.copy_within(
            OFF_ENTRY_CONTROL_BINDING..OFF_ENTRY_CONTROL_BINDING_END,
            OFF_ENTRY_PROVISION_BINDING,
        );
        assert!(NetworkApplications::decode(&object(&[equal])).is_err());
        let mut pair = valid;
        name(&mut pair, OFF_ENTRY_REQUEST_NOTIFICATION, b"request");
        assert!(NetworkApplications::decode(&object(&[pair])).is_err());
        name(&mut pair, OFF_ENTRY_COMPLETION_NOTIFICATION, b"complete");
        name(&mut pair, OFF_ENTRY_SUPERVISION_BINDING, b"supervisor");
        assert!(NetworkApplications::decode(&object(&[pair])).is_ok());
    }
    #[test]
    fn exact_capacity_names_and_listener_discriminants_are_bounded() {
        let entries = core::array::from_fn::<_, MAX_APPLICATIONS, _>(|index| {
            client(index as u8 + 1, BACKEND_EXTERNAL)
        });
        assert!(NetworkApplications::decode(&object(&entries)).is_ok());
        let mut full_name = entries[0];
        full_name[OFF_ENTRY_CONTROL_BINDING..OFF_ENTRY_CONTROL_BINDING_END].fill(b'x');
        assert_eq!(
            NetworkApplications::decode(&object(&[full_name]))
                .unwrap()
                .application(0)
                .unwrap()
                .control_binding
                .len(),
            BINDING_BYTES
        );
        let peer = client(1, BACKEND_LOOPBACK);
        for backend in [0, 3] {
            let mut entry = listener();
            entry[OFF_ENTRY_BACKEND] = backend;
            assert!(NetworkApplications::decode(&object(&[peer, entry])).is_err());
        }
        for rights in [0, RIGHT_SEND | RIGHT_RECV, RIGHT_LISTEN | 1, u16::MAX] {
            let mut entry = listener();
            entry[OFF_ENTRY_RIGHTS..OFF_ENTRY_RIGHTS_END].copy_from_slice(&rights.to_le_bytes());
            assert!(NetworkApplications::decode(&object(&[peer, entry])).is_err());
        }
        let mut duplicate_notifications = entries[0];
        name(
            &mut duplicate_notifications,
            OFF_ENTRY_REQUEST_NOTIFICATION,
            b"same",
        );
        name(
            &mut duplicate_notifications,
            OFF_ENTRY_COMPLETION_NOTIFICATION,
            b"same",
        );
        assert!(NetworkApplications::decode(&object(&[duplicate_notifications])).is_err());
    }

    #[test]
    fn distinct_holders_cannot_claim_the_same_listener_endpoint() {
        let mut second = listener();
        second[OFF_ENTRY_HOLDER_IDENTITY..OFF_ENTRY_HOLDER_IDENTITY_END].fill(3);
        let entries = [client(1, BACKEND_LOOPBACK), listener(), second];
        assert_eq!(
            NetworkApplications::decode(&object(&entries)).err(),
            Some(DecodeError::InvalidEntry)
        );
        second[OFF_ENTRY_LOCAL_PORT..OFF_ENTRY_LOCAL_PORT_END]
            .copy_from_slice(&8081u16.to_le_bytes());
        assert!(NetworkApplications::decode(&object(&[entries[0], entries[1], second])).is_ok());
    }

    #[test]
    fn listener_requires_exact_loopback_peer_and_independent_bounded_rights() {
        let peer = client(1, BACKEND_LOOPBACK);
        let valid = listener();
        for offset in [
            OFF_ENTRY_BACKEND,
            OFF_ENTRY_LOCAL_IPV4,
            OFF_ENTRY_LOCAL_PORT,
            OFF_ENTRY_ALLOWED_PEER_IDENTITY,
            OFF_ENTRY_RIGHTS,
            OFF_ENTRY_PEER_KIND,
        ] {
            let mut entry = valid;
            entry[offset] = 0;
            if offset == OFF_ENTRY_LOCAL_PORT {
                entry[OFF_ENTRY_LOCAL_PORT..OFF_ENTRY_LOCAL_PORT_END].fill(0);
            }
            assert!(
                NetworkApplications::decode(&object(&[peer, entry])).is_err(),
                "offset={offset}"
            );
        }
        for (offset, value) in [
            (OFF_ENTRY_BACKLOG, 0),
            (OFF_ENTRY_BACKLOG, 2),
            (OFF_ENTRY_ACCEPTED_SOCKET_LIMIT, 0),
            (OFF_ENTRY_ACCEPTED_SOCKET_LIMIT, MAX_ACCEPTED_SOCKETS + 1),
            (OFF_ENTRY_BYTE_BUDGET, 4095),
            (OFF_ENTRY_BYTE_BUDGET, MAX_BYTE_BUDGET + 1),
            (OFF_ENTRY_TIMER_BUDGET, 0),
            (OFF_ENTRY_TIMER_BUDGET, MAX_TIMER_BUDGET + 1),
            (OFF_ENTRY_QUEUE_DEPTH, 1),
            (OFF_ENTRY_QUEUE_DEPTH, 3),
            (OFF_ENTRY_QUEUE_DEPTH, MAX_QUEUE_DEPTH + 1),
            (OFF_ENTRY_RETRY_LIMIT, MAX_RETRY_LIMIT + 1),
            (OFF_ENTRY_RECONNECT_LIMIT, MAX_RECONNECT_LIMIT + 1),
        ] {
            let mut entry = valid;
            put32(&mut entry, offset, value);
            assert_eq!(
                NetworkApplications::decode(&object(&[peer, entry])).err(),
                Some(DecodeError::Impossible),
                "offset={offset}"
            );
        }
        let mut maximum = valid;
        for (offset, value) in [
            (OFF_ENTRY_BACKLOG, 1),
            (OFF_ENTRY_ACCEPTED_SOCKET_LIMIT, MAX_ACCEPTED_SOCKETS),
            (OFF_ENTRY_BYTE_BUDGET, MAX_BYTE_BUDGET),
            (OFF_ENTRY_TIMER_BUDGET, MAX_TIMER_BUDGET),
            (OFF_ENTRY_RETRY_LIMIT, MAX_RETRY_LIMIT),
            (OFF_ENTRY_RECONNECT_LIMIT, MAX_RECONNECT_LIMIT),
        ] {
            put32(&mut maximum, offset, value);
        }
        assert!(NetworkApplications::decode(&object(&[peer, maximum])).is_ok());
        for backlog in 2..=MAX_ACCEPTED_SOCKETS {
            let mut unsupported = maximum;
            put32(&mut unsupported, OFF_ENTRY_BACKLOG, backlog);
            assert_eq!(
                NetworkApplications::decode(&object(&[peer, unsupported])).err(),
                Some(DecodeError::Impossible)
            );
        }
        assert_eq!(
            NetworkApplications::decode(&object(&[valid])).err(),
            Some(DecodeError::InvalidPeer)
        );
        assert_eq!(
            NetworkApplications::decode(&object(&[client(1, BACKEND_EXTERNAL), valid])).err(),
            Some(DecodeError::InvalidPeer)
        );
        let mut self_peer = valid;
        self_peer[OFF_ENTRY_ALLOWED_PEER_IDENTITY..OFF_ENTRY_ALLOWED_PEER_IDENTITY_END].fill(2);
        assert!(NetworkApplications::decode(&object(&[peer, self_peer])).is_err());
        for rights in [
            RIGHT_LISTEN,
            RIGHT_LISTEN | RIGHT_SEND,
            RIGHT_LISTEN | RIGHT_RECV,
        ] {
            let mut entry = valid;
            entry[OFF_ENTRY_RIGHTS..OFF_ENTRY_RIGHTS_END].copy_from_slice(&rights.to_le_bytes());
            assert!(NetworkApplications::decode(&object(&[peer, entry])).is_ok());
        }
    }

    #[test]
    fn external_listener_admits_one_exact_remote_address_and_no_holder() {
        let valid = external_listener();
        let table_bytes = object(&[valid]);
        let table = NetworkApplications::decode(&table_bytes).unwrap();
        let entry = table.application(0).unwrap();
        assert_eq!(entry.backend, Backend::External);
        assert_eq!(entry.admitted_peer_ipv4, [10, 0, 0, 2]);
        assert_eq!(entry.allowed_peer_identity, [0; 32]);
        // A loopback listener cannot carry a remote address, nor an external
        // one a holder; the discriminant must match the backend.
        let mut remote_loopback = listener();
        remote_loopback[OFF_ENTRY_ADMITTED_PEER_IPV4..OFF_ENTRY_ADMITTED_PEER_IPV4_END]
            .copy_from_slice(&[10, 0, 0, 2]);
        assert!(
            NetworkApplications::decode(&object(&[client(1, BACKEND_LOOPBACK), remote_loopback]))
                .is_err()
        );
        let mut holder_external = valid;
        holder_external[OFF_ENTRY_ALLOWED_PEER_IDENTITY..OFF_ENTRY_ALLOWED_PEER_IDENTITY_END]
            .fill(1);
        assert!(
            NetworkApplications::decode(&object(&[client(1, BACKEND_LOOPBACK), holder_external]))
                .is_err()
        );
        let mut wrong_kind = valid;
        wrong_kind[OFF_ENTRY_PEER_KIND] = PEER_HOLDER;
        assert!(NetworkApplications::decode(&object(&[wrong_kind])).is_err());
        for (offset, address) in [
            (OFF_ENTRY_ADMITTED_PEER_IPV4, [0, 0, 0, 0]),
            (OFF_ENTRY_ADMITTED_PEER_IPV4, [127, 0, 0, 1]),
            (OFF_ENTRY_ADMITTED_PEER_IPV4, [224, 0, 0, 1]),
            (OFF_ENTRY_ADMITTED_PEER_IPV4, [255, 255, 255, 255]),
            (OFF_ENTRY_ADMITTED_PEER_IPV4, [10, 0, 0, 1]),
            (OFF_ENTRY_LOCAL_IPV4, [0, 0, 0, 0]),
            (OFF_ENTRY_LOCAL_IPV4, [127, 0, 0, 1]),
            (OFF_ENTRY_LOCAL_IPV4, [10, 0, 0, 2]),
        ] {
            let mut entry = valid;
            entry[offset..offset + 4].copy_from_slice(&address);
            assert_eq!(
                NetworkApplications::decode(&object(&[entry])).err(),
                Some(DecodeError::InvalidEntry),
                "offset={offset} address={address:?}"
            );
        }
        let mut client_address = client(1, BACKEND_EXTERNAL);
        client_address[OFF_ENTRY_ADMITTED_PEER_IPV4] = 10;
        assert!(NetworkApplications::decode(&object(&[client_address])).is_err());
        let mut duplicate = valid;
        duplicate[OFF_ENTRY_HOLDER_IDENTITY..OFF_ENTRY_HOLDER_IDENTITY_END].fill(3);
        assert_eq!(
            NetworkApplications::decode(&object(&[valid, duplicate])).err(),
            Some(DecodeError::InvalidEntry)
        );
        let mut backlog = valid;
        put32(&mut backlog, OFF_ENTRY_BACKLOG, 2);
        assert_eq!(
            NetworkApplications::decode(&object(&[backlog])).err(),
            Some(DecodeError::Impossible)
        );
    }

    #[test]
    fn declared_socket_options_are_decoded_and_bounded_for_every_role() {
        let peer = client(1, BACKEND_LOOPBACK);
        for row in [client(1, BACKEND_EXTERNAL), external_listener()] {
            let mut tuned = row;
            put32(&mut tuned, OFF_ENTRY_KEEPALIVE_MS, 500);
            put32(&mut tuned, OFF_ENTRY_IDLE_TIMEOUT_MS, 2000);
            tuned[OFF_ENTRY_HOP_LIMIT] = 7;
            tuned[OFF_ENTRY_NAGLE] = 0;
            let bytes = object(&[tuned]);
            let table = NetworkApplications::decode(&bytes).unwrap();
            assert_eq!(
                table.application(0).unwrap().options,
                SocketOptions {
                    keepalive_ms: 500,
                    idle_timeout_ms: 2000,
                    hop_limit: 7,
                    nagle: false,
                    rx_buffer_bytes: MIN_BUFFER_BYTES,
                    tx_buffer_bytes: MIN_BUFFER_BYTES,
                }
            );
            for (offset, value, valid) in [
                (OFF_ENTRY_KEEPALIVE_MS, 0, true),
                (OFF_ENTRY_KEEPALIVE_MS, MIN_KEEPALIVE_MS, true),
                (OFF_ENTRY_KEEPALIVE_MS, MAX_KEEPALIVE_MS, true),
                (OFF_ENTRY_KEEPALIVE_MS, MIN_KEEPALIVE_MS - 1, false),
                (OFF_ENTRY_KEEPALIVE_MS, MAX_KEEPALIVE_MS + 1, false),
                (OFF_ENTRY_IDLE_TIMEOUT_MS, MIN_IDLE_TIMEOUT_MS, true),
                (OFF_ENTRY_IDLE_TIMEOUT_MS, MAX_IDLE_TIMEOUT_MS, true),
                (OFF_ENTRY_IDLE_TIMEOUT_MS, 0, false),
                (OFF_ENTRY_IDLE_TIMEOUT_MS, MIN_IDLE_TIMEOUT_MS - 1, false),
                (OFF_ENTRY_IDLE_TIMEOUT_MS, MAX_IDLE_TIMEOUT_MS + 1, false),
            ] {
                let mut entry = tuned;
                put32(&mut entry, offset, value);
                assert_eq!(
                    NetworkApplications::decode(&object(&[entry])).is_ok(),
                    valid,
                    "offset={offset} value={value}"
                );
                if !valid {
                    assert_eq!(
                        NetworkApplications::decode(&object(&[entry])).err(),
                        Some(DecodeError::Impossible)
                    );
                }
            }
            for (offset, value, valid) in [
                (OFF_ENTRY_HOP_LIMIT, 0, false),
                (OFF_ENTRY_HOP_LIMIT, MIN_HOP_LIMIT, true),
                (OFF_ENTRY_HOP_LIMIT, MAX_HOP_LIMIT, true),
                (OFF_ENTRY_NAGLE, 1, true),
                (OFF_ENTRY_NAGLE, 2, false),
                (OFF_ENTRY_NAGLE, 255, false),
            ] {
                let mut entry = tuned;
                entry[offset] = value;
                assert_eq!(
                    NetworkApplications::decode(&object(&[entry])).is_ok(),
                    valid,
                    "offset={offset} value={value}"
                );
            }
        }
        // A loopback listener's options are bounded like any other row's.
        let mut listener = listener();
        listener[OFF_ENTRY_HOP_LIMIT] = 0;
        assert_eq!(
            NetworkApplications::decode(&object(&[peer, listener])).err(),
            Some(DecodeError::Impossible)
        );
        // Version 2 rows, which carry no options, are refused whole.
        let mut version_two = object(&[client(1, BACKEND_EXTERNAL)]);
        put32(&mut version_two, OFF_HEADER_FORMAT_VERSION, 2);
        assert_eq!(
            NetworkApplications::decode(&version_two).err(),
            Some(DecodeError::UnsupportedVersion)
        );
    }

    #[test]
    fn declared_buffer_sizes_are_decoded_and_bounded_for_every_role() {
        let peer = client(1, BACKEND_LOOPBACK);
        let admitted = [2048, 4096, 8192, 16384, 32768, 65536];
        let refused = [0, 1024, 2047, 3072, 65535, 131072, u32::MAX];
        for row in [client(1, BACKEND_EXTERNAL), external_listener()] {
            for offset in [OFF_ENTRY_RX_BUFFER_BYTES, OFF_ENTRY_TX_BUFFER_BYTES] {
                for value in admitted {
                    let mut entry = row;
                    put32(&mut entry, offset, value);
                    if entry[OFF_ENTRY_ROLE] == ROLE_LISTENER {
                        put32(&mut entry, OFF_ENTRY_BYTE_BUDGET, MAX_BYTE_BUDGET);
                    }
                    let bytes = object(&[entry]);
                    let options = NetworkApplications::decode(&bytes)
                        .unwrap()
                        .application(0)
                        .unwrap()
                        .options;
                    let declared = if offset == OFF_ENTRY_RX_BUFFER_BYTES {
                        options.rx_buffer_bytes
                    } else {
                        options.tx_buffer_bytes
                    };
                    assert_eq!(declared, value, "offset={offset} value={value}");
                }
                for value in refused {
                    let mut entry = row;
                    put32(&mut entry, offset, value);
                    assert_eq!(
                        NetworkApplications::decode(&object(&[entry])).err(),
                        Some(DecodeError::Impossible),
                        "offset={offset} value={value}"
                    );
                }
            }
        }
        // A listener's budget covers both buffers of every socket it may accept.
        let mut large = listener();
        put32(&mut large, OFF_ENTRY_RX_BUFFER_BYTES, 65536);
        put32(&mut large, OFF_ENTRY_TX_BUFFER_BYTES, 65536);
        put32(&mut large, OFF_ENTRY_ACCEPTED_SOCKET_LIMIT, 4);
        put32(&mut large, OFF_ENTRY_BACKLOG, 1);
        put32(&mut large, OFF_ENTRY_TIMER_BUDGET, 4);
        put32(&mut large, OFF_ENTRY_BYTE_BUDGET, 4 * 131072);
        assert!(NetworkApplications::decode(&object(&[peer, large])).is_ok());
        put32(&mut large, OFF_ENTRY_BYTE_BUDGET, 4 * 131072 - 1);
        assert_eq!(
            NetworkApplications::decode(&object(&[peer, large])).err(),
            Some(DecodeError::Impossible)
        );
        // A nonzero byte in the shortened reserved tail is refused.
        let mut reserved = client(1, BACKEND_EXTERNAL);
        reserved[OFF_ENTRY_RESERVED] = 1;
        assert_eq!(
            NetworkApplications::decode(&object(&[reserved])).err(),
            Some(DecodeError::InvalidEntry)
        );
        // Version 3 rows, which carry no buffer sizes, are refused whole.
        let mut version_three = object(&[client(1, BACKEND_EXTERNAL)]);
        put32(&mut version_three, OFF_HEADER_FORMAT_VERSION, 3);
        assert_eq!(
            NetworkApplications::decode(&version_three).err(),
            Some(DecodeError::UnsupportedVersion)
        );
    }

    /// A loopback listener of kind two-holders: the clients 1 and 3, and room for two sockets.
    fn two_peer_listener() -> [u8; ENTRY_BYTES] {
        let mut bytes = listener();
        bytes[OFF_ENTRY_PEER_KIND] = PEER_HOLDERS;
        bytes[OFF_ENTRY_SECOND_PEER_IDENTITY..OFF_ENTRY_SECOND_PEER_IDENTITY_END].fill(3);
        put32(&mut bytes, OFF_ENTRY_ACCEPTED_SOCKET_LIMIT, 2);
        put32(&mut bytes, OFF_ENTRY_BYTE_BUDGET, 8192);
        bytes
    }

    #[test]
    fn a_loopback_listener_admits_two_local_clients() {
        let bytes = object(&[
            client(1, BACKEND_LOOPBACK),
            two_peer_listener(),
            client(3, BACKEND_LOOPBACK),
        ]);
        let table = NetworkApplications::decode(&bytes).unwrap();
        let row = table.by_holder(&[2; 32]).unwrap();
        assert_eq!(row.allowed_peer_identity, [1; 32]);
        assert_eq!(row.second_peer_identity, [3; 32]);
        assert_eq!(row.accepted_socket_limit, 2);
        // A row of one peer keeps its second identity zero, so its bytes are what they were.
        let one = object(&[client(1, BACKEND_LOOPBACK), listener()]);
        let one = NetworkApplications::decode(&one).unwrap();
        assert_eq!(
            one.by_holder(&[2; 32]).unwrap().second_peer_identity,
            [0; 32]
        );
        assert_eq!(PEER_HOLDERS, 3);
    }

    #[test]
    fn a_row_that_admits_two_clients_is_refused_for_each_way_it_can_be_wrong() {
        let clients = [client(1, BACKEND_LOOPBACK), client(3, BACKEND_LOOPBACK)];
        // Sorted by holder identity: 1, 2 (the listener), 3.
        let sorted = |row: [u8; ENTRY_BYTES]| {
            NetworkApplications::decode(&object(&[clients[0], row, clients[1]])).err()
        };
        assert_eq!(sorted(two_peer_listener()), None);
        let mut zero = two_peer_listener();
        zero[OFF_ENTRY_SECOND_PEER_IDENTITY..OFF_ENTRY_SECOND_PEER_IDENTITY_END].fill(0);
        assert_eq!(sorted(zero), Some(DecodeError::InvalidEntry));
        let mut same = two_peer_listener();
        same[OFF_ENTRY_SECOND_PEER_IDENTITY..OFF_ENTRY_SECOND_PEER_IDENTITY_END].fill(1);
        assert_eq!(sorted(same), Some(DecodeError::InvalidEntry));
        let mut itself = two_peer_listener();
        itself[OFF_ENTRY_SECOND_PEER_IDENTITY..OFF_ENTRY_SECOND_PEER_IDENTITY_END].fill(2);
        assert_eq!(sorted(itself), Some(DecodeError::InvalidEntry));
        let mut room = two_peer_listener();
        put32(&mut room, OFF_ENTRY_ACCEPTED_SOCKET_LIMIT, 1);
        assert_eq!(sorted(room), Some(DecodeError::InvalidEntry));
        // A second identity that names no client row, or a row that is not a loopback client, is refused across rows.
        let mut unknown = two_peer_listener();
        unknown[OFF_ENTRY_SECOND_PEER_IDENTITY..OFF_ENTRY_SECOND_PEER_IDENTITY_END].fill(4);
        assert_eq!(sorted(unknown), Some(DecodeError::InvalidPeer));
        let bytes = object(&[
            client(1, BACKEND_LOOPBACK),
            two_peer_listener(),
            client(3, BACKEND_EXTERNAL),
        ]);
        assert_eq!(
            NetworkApplications::decode(&bytes).err(),
            Some(DecodeError::InvalidPeer)
        );
        // A row of one peer that carries a second identity, and a client or an external row that does, are refused.
        let mut one = listener();
        one[OFF_ENTRY_SECOND_PEER_IDENTITY..OFF_ENTRY_SECOND_PEER_IDENTITY_END].fill(3);
        assert_eq!(sorted(one), Some(DecodeError::InvalidEntry));
        let mut client_row = client(1, BACKEND_LOOPBACK);
        client_row[OFF_ENTRY_SECOND_PEER_IDENTITY] = 1;
        assert_eq!(
            NetworkApplications::decode(&object(&[client_row])).err(),
            Some(DecodeError::InvalidEntry)
        );
        let mut external_row = external_listener();
        external_row[OFF_ENTRY_SECOND_PEER_IDENTITY] = 1;
        assert_eq!(
            NetworkApplications::decode(&object(&[external_row])).err(),
            Some(DecodeError::InvalidEntry)
        );
        // An external listener cannot take the new kind, and an unknown kind stays unknown.
        let mut kind_external = external_listener();
        kind_external[OFF_ENTRY_PEER_KIND] = PEER_HOLDERS;
        assert!(NetworkApplications::decode(&object(&[kind_external])).is_err());
        let mut unknown_kind = two_peer_listener();
        unknown_kind[OFF_ENTRY_PEER_KIND] = 4;
        assert_eq!(sorted(unknown_kind), Some(DecodeError::InvalidEntry));
    }
}
