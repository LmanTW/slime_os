//! One transport shared by the connections of several links.
//!
//! A node that holds two connections of the network service drives two links, and each link owns a [`Connection`] that reaches the
//! service through one `NetworkIo`. `NetworkIo` takes `&mut self` for every operation, so two links that each held `&mut NetworkIo`
//! would not compile. [`Shared`] owns the transport behind a `RefCell`, and [`Wire`] is one connection's view of it. A `Wire` borrows
//! the cell for one operation and releases it, so a link never holds the transport between two calls.
//!
//! The module adds no state per connection: a reset on one connection ends that connection's stream and nothing else.
//! `scripts/lib/zenoh_rmw_shared_io_exam.py` owns every line the test of this module must print.

#[cfg(feature = "component-runtime")]
use crate::network_io::{Connection as ServiceConnection, NetworkIo};
use crate::zenoh_link::LinkError;
use crate::zenoh_node::{Connection, Reply};
use core::cell::RefCell;
use slime_proto::network_service as net;

#[cfg(test)]
#[path = "zenoh_rmw_shared_io/tests.rs"]
mod tests;

/// The two non-blocking operations a node performs on a connection, on a transport that names its connections.
pub trait Transport {
    type Conn;
    fn send(&mut self, conn: &Self::Conn, bytes: &[u8]) -> Result<Reply, LinkError>;
    fn recv(&mut self, conn: &Self::Conn, bytes: &mut [u8]) -> Result<Reply, LinkError>;
}

/// The reply of one service operation, reduced to what a byte stream needs. The stream ends only when the service says so.
pub const fn reply_from(success: bool, status: i32, transferred: u64, flags: u32) -> Reply {
    Reply {
        success,
        status,
        transferred,
        end_of_stream: flags == net::FLAG_END_OF_STREAM,
    }
}

/// The network service's own transport. It exists only where `network_io` does, so a host build without `component-runtime` does not
/// compile it, and the booted components are what use it.
#[cfg(feature = "component-runtime")]
impl Transport for NetworkIo<'_> {
    type Conn = ServiceConnection;

    fn send(&mut self, conn: &Self::Conn, bytes: &[u8]) -> Result<Reply, LinkError> {
        self.send_nonblocking(conn, bytes)
            .map(|reply| {
                reply_from(
                    reply.is_success(),
                    reply.status_detail,
                    reply.transferred,
                    reply.flags,
                )
            })
            .map_err(|_| LinkError::Reset)
    }

    fn recv(&mut self, conn: &Self::Conn, bytes: &mut [u8]) -> Result<Reply, LinkError> {
        self.recv_nonblocking(conn, bytes)
            .map(|reply| {
                reply_from(
                    reply.is_success(),
                    reply.status_detail,
                    reply.transferred,
                    reply.flags,
                )
            })
            .map_err(|_| LinkError::Reset)
    }
}

/// A transport that several links reach through [`Wire`]s.
pub struct Shared<T: Transport> {
    inner: RefCell<T>,
}

impl<T: Transport> Shared<T> {
    pub const fn new(transport: T) -> Self {
        Self {
            inner: RefCell::new(transport),
        }
    }

    /// The view of one connection. It borrows the transport for one operation at a time.
    pub const fn wire<'a>(&'a self, conn: &'a T::Conn) -> Wire<'a, T> {
        Wire { shared: self, conn }
    }

    pub fn into_inner(self) -> T {
        self.inner.into_inner()
    }
}

/// One connection of a [`Shared`] transport, as the connection a stream drives.
pub struct Wire<'a, T: Transport> {
    shared: &'a Shared<T>,
    conn: &'a T::Conn,
}

impl<T: Transport> Connection for Wire<'_, T> {
    fn send(&mut self, bytes: &[u8]) -> Result<Reply, LinkError> {
        // A borrow that is already held is a bug in the owner. It ends the stream and does not panic.
        self.shared
            .inner
            .try_borrow_mut()
            .map_err(|_| LinkError::Reset)?
            .send(self.conn, bytes)
    }

    fn recv(&mut self, bytes: &mut [u8]) -> Result<Reply, LinkError> {
        self.shared
            .inner
            .try_borrow_mut()
            .map_err(|_| LinkError::Reset)?
            .recv(self.conn, bytes)
    }
}
