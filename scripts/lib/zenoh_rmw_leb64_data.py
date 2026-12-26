"""What the real eclipse-zenoh 1.0.0 codec does with a 64-bit unsigned integer, as one run of its crates printed it.

The run is a host program of four lines that links `zenoh-codec` 1.0.0 and calls its `WCodec<u64>` on each value and its
`RCodec<u64>` on each byte string. It used the crates from the registry the cross-check in `verification/zenoh-xcheck` uses.
Its source is the `write` and `read` of `zenoh-codec-1.0.0/src/core/zint.rs`: a value takes at most 9 bytes, and the ninth byte
carries 8 bits, not 7. A standard LEB128 takes 10 bytes for a value of 2^63 and above.

`WRITES` is (label, value, the bytes the real writer produced). The value of `captured-time` is the Put stamp of the capture in
`zenoh_rmw_router_data`, and its bytes are the ones that capture holds. `READS` is (label, the bytes, the value the real reader returned,
the bytes it left unread). The real reader takes a byte string that is not canonical. The exam does not hold the profile to that.
"""

from __future__ import annotations

WRITES = (
    ("zero", 0, "00"),
    ("one-byte-max", 127, "7f"),
    ("two-bytes", 128, "8001"),
    ("eight-bytes-max", (1 << 56) - 1, "ffffffffffffff7f"),
    ("nine-bytes-min", 1 << 56, "808080808080808001"),
    ("below-2-63", (1 << 63) - 1, "ffffffffffffffff7f"),
    ("two-to-the-63", 1 << 63, "808080808080808080"),
    ("u64-max", (1 << 64) - 1, "ffffffffffffffffff"),
    ("captured-time", 7_710_881_841_417_541_488, "f0aecfb5e4c5a3816b"),
)

READS = (
    ("nine-bytes-of-ones", "ffffffffffffffffff", (1 << 64) - 1, 0),
    ("ten-bytes-of-u64-max", "ffffffffffffffffff01", (1 << 64) - 1, 1),
    ("ninth-byte-zero", "808080808080808000", 0, 0),
    ("padded-one", "8100", 1, 0),
)
