"""Bytes a stock eclipse-zenoh 1.0.0 peer put on its multicast scouting group, and what it answered, captured once.

Provenance, one x86_64 Linux host, loopback only:

* peer: the wheel `eclipse_zenoh-1.0.0-cp38-abi3-manylinux_2_17_x86_64` (SHA-256 1763912951ecd2a3706f668faf0541245387096b37a4fefb73af7848dadd46ff,
  the pin of `zenoh_listener_peer`), in `mode` peer with `scouting/multicast/enabled` true on the interface `lo`,
  `scouting/gossip/enabled` false, and the `listen/endpoints` named for each HELLO below. Every other key kept its default.
* the stock peer's own SCOUTs were read by a plain UDP socket that joined 224.0.0.224 port 7446 on 127.0.0.1. A client-mode
  peer was run the same way and its SCOUT was read the same way.
* every other SCOUT is a datagram that a plain UDP socket bound to 127.0.0.1 sent to 224.0.0.224 port 7446. The reply, if any,
  came back to that socket within 2 s. `answered` means one HELLO came back, `silent` means none did.

A HELLO carries the peer's ZID as little-endian bytes, so its bytes are the printed ZID reversed. The peer wrote the two locators of
`two-tcp` and of `tcp-udp` in the opposite order to the one configured; a decoder keeps the order of the wire. The version byte of every
message is 9.

What this does not cover: a router or a client answering a SCOUT, a HELLO the peer sends without being asked, a message with an
extension that a stock peer writes, a SCOUT or HELLO over unicast, any peer other than eclipse-zenoh 1.0.0, and a SCOUT that a
peer receives from a peer on another interface.
"""

VERSION = 9

# (name, bytes of a SCOUT the stock peer wrote on its own, what it asked for)
SCOUTS = (
    ("stock-peer-scout", "010903", 3),
    ("stock-client-scout", "010901", 1),
)

# (name, ZID as printed by the peer, bytes of the HELLO it answered with, locators in wire order)
HELLOS = (
    (
        "one-tcp",
        "c038a7a90dc105471a67b3cfd149e5a1",
        "2209f1a1e549d1cfb3671a4705c10da9a738c001137463702f3132372e302e302e313a3137343730",
        ("tcp/127.0.0.1:17470",),
    ),
    (
        "two-tcp",
        "6d9ceb5108d588aa353309594bd505ec",
        "2209f1ec05d54b59093335aa88d50851eb9c6d02137463702f3132372e302e302e313a3137343732137463702f3132372e302e302e313a3137343731",
        ("tcp/127.0.0.1:17472", "tcp/127.0.0.1:17471"),
    ),
    (
        "tcp-udp",
        "55e64ba25f2213bfeb4533b14997096a",
        "2209f16a099749b13345ebbf13225fa24be65502137564702f3132372e302e302e313a3137343734137463702f3132372e302e302e313a3137343733",
        ("udp/127.0.0.1:17474", "tcp/127.0.0.1:17473"),
    ),
)

# (name, datagram sent to the group, whether the stock peer answered it with a HELLO)
INPUTS = (
    ("scout-any", "010907", "answered"),
    ("scout-peer", "010902", "answered"),
    ("scout-nobody", "010900", "silent"),
    ("scout-zid-1", "01090faa", "answered"),
    ("scout-zid-4", "01093b01020304", "answered"),
    ("scout-zid-16", "0109ff0102030405060708090a0b0c0d0e0f10", "answered"),
    ("scout-zid-ends-in-zero", "01091f0100", "answered"),
    ("scout-zid-all-zero", "01090f00", "silent"),
    ("scout-zid-short", "01093f0102", "silent"),
    ("scout-zid-length-without-flag", "010947", "answered"),
    ("scout-trailing-byte", "01090700", "answered"),
    ("scout-extension", "81090701", "answered"),
    ("scout-two-extensions", "8109078101", "answered"),
    ("scout-header-bit-6", "410907", "answered"),
    ("scout-truncated", "0109", "silent"),
    ("scout-empty", "", "silent"),
    ("scout-version-0", "010007", "answered"),
    ("scout-version-255", "01ff07", "answered"),
    ("hello-to-peer", "020901aa", "silent"),
)

# SCOUT `what` values 0 to 7 sent to one peer, and whether it answered each. The peer matched the bit for its own role (peer, 2).
MATCH_PEER = (
    (0, "silent"),
    (1, "silent"),
    (2, "answered"),
    (3, "answered"),
    (4, "silent"),
    (5, "silent"),
    (6, "answered"),
    (7, "answered"),
)


def rows() -> str:
    """The captures as the Rust test reads them from `ZENOH_SCOUTING_CAPTURES`, one row to a line."""
    out = [f"scout {name} {data} {what}" for name, data, what in SCOUTS]
    out += [f"hello {name} {zid} {data} {','.join(locators)}" for name, zid, data, locators in HELLOS]
    out += [f"input {name} {data} {stock}" for name, data, stock in INPUTS]
    out += [f"match {what} {stock}" for what, stock in MATCH_PEER]
    return "\n".join(out)
