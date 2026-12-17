# Zenoh links over TLS and over a serial line

**Status:** Proposed
**Related work items:** none yet. The planning PR that lands the items and their exams follows this record.
Zenoh Profile 0 epic: `01a0f5fa-f2c4-71cf-962b-c62cbea2ef68`.

## Context

[Zenoh Profile 0](zenoh-profile0-transport.md) carries one session over one TCP connection that the
[network service](../architecture/network-service.md) grants. `Link` in `components/lib/src/zenoh_link.rs` reads and
writes a `ByteLink`, and `StreamFramerOf` cuts the 2-byte length prefix. The
[architecture page](../architecture/zenoh-transport.md) lists transport security as not implemented.

Two facts about the repository bound this decision.

- **A serial driver exists, and it neither reads nor fits the Zenoh platform.** `components/services/uart16550-driver` and
  `components/lib/src/uart16550.rs` drive a 16550 UART through a mapped MMIO page, with bounded polled transmit. The
  `serial-device/v1` contract has one operation, `OP_WRITE`, with at most 52 payload bytes. Nothing reads a byte from a
  line. The driver's `line.rs` names no line, so it answers `STATUS_NO_DEVICE` on every platform.
- **No TLS stack exists.** [`network-data-plane.md`](../plans/network-data-plane.md) states that its obligations do not qualify TLS.

## What upstream eclipse-zenoh 1.0.0 does

The observations below come from the upstream sources at tag `1.0.0` and from `z-serial` 0.2.3.

| Link | Framing on the line | Frame bound | Feature in the default wheel build |
| --- | --- | --- | --- |
| `tcp` | Zenoh's 2-byte length prefix | 65535 bytes | yes |
| `tls` | The same prefix inside a TLS stream | 65535 bytes | yes (`transport_tls`) |
| `serial` | `z-serial`: COBS with sentinel `0x00`, a length field, the data, a CRC32 | 1500 bytes (`MAX_MTU`) | no |

The pinned `eclipse-zenoh==1.0.0` wheel that the existing exams use lists `transport_quic`, `transport_tcp`,
`transport_tls`, `transport_udp`, `transport_unixsock-stream` and `transport_ws` in its `default` features. It does not
list `transport_serial`. That feature exists in `zenoh` 1.0.0 and must be built in.

A serial line is not a byte stream for Zenoh. The `z-serial` frame replaces the length prefix. A serial link therefore
needs its own framer beside `StreamFramerOf`, and the framer must be judged against `z-serial` bytes.

## Decision

Add two link transports, in this order. Each is its own slice with its own exam.

1. **TLS over TCP first, as a client.** The guest connects out as a TLS client to a stock listener and carries the
   same Profile 0 session inside the stream. The session and `Link` do not change.
2. **Serial second, one line, one peer.** A new `ByteLink` over a serial line carries one Profile 0 session. A new framer
   implements the `z-serial` frame: COBS with sentinel `0x00`, a length field, the data and a CRC32, at most 1500 data
   bytes. A frame with a bad CRC, a bad COBS run or a wrong length is dropped and counted, never delivered.

The owner chose TLS first. The first TLS work item settles the dependency risk. The serial slice does not wait on a
failed TLS check. The owner dropped vsock: this record plans no vsock link.

### TLS over TCP

- **The stack is a pinned dependency.** The candidate is `rustls` with a `no_std`-capable provider. The record does not
  pin a version, because `rustls` 0.23.13, the version upstream 1.0.0 uses, carries five advisories. The work item must
  show three facts. The dependency builds `no_std` on the target. `just deny` passes with the dependency in the graph, so
  it reports no advisory, no license refusal and no ban. It stays out of every closure that does not use it. The owner
  chose a passing `just deny` as the exit condition. `deny.toml` gains no ignore for this dependency. If a fact fails,
  the item stays open until a crate release fixes it.
- **Entropy comes from a granted capability.** The handshake needs random bytes. It takes them from `entropy-service`. A
  holder with no entropy grant cannot open a TLS link. `getrandom` has no backend on a bare-metal target, so the
  component supplies one through its `custom` feature.
- **The validation time is fixed by the generation.** The repository has no calendar-time source. `clock-authority/v2`
  grants timers and simulated time, and a monotonic read measures time since boot. The generation therefore declares one
  time, and the link checks each certificate's validity window against it. A certificate that expired after that time is
  still accepted until a new generation declares a later time. A calendar-time source is the proper fix, and it is a
  separate decision.
- **Trust is declared by the generation.** The generation names the trust anchor and, for mutual TLS, the client
  certificate and key. The key crosses a process boundary only as a granted object, never as a path. The record format is a
  Zutai schema under `contracts/`.
- **The server name is checked.** The link refuses a certificate whose name does not match the destination row. Upstream
  checks it by default (`verify_name_on_connect`), and so does this link.
- **TLS 1.3 only.** The link refuses older versions. One version keeps the exam's refusal set small.
- **The stock peer is the pinned wheel.** `transport_tls` is in the wheel's default features. The exam keeps one stock
  listener on a host TLS endpoint, with a certificate that the exam generates and discards.

### Serial

- **The platform is `aarch64 virt`, with a new PL011 driver.** The owner chose it. QEMU 11.0.1 gives that machine two
  PL011 UARTs, one for the console and one for the link. The existing driver does not fit it, because PL011 has another
  register layout. The Raspberry Pi 5 pin also names a PL011.
- **The second port has an exam and an implementation.** `specs/product.zt` holds the requirements for a second serial
  port, bound to `sel4_serial_graph_check`, and `check-sel4-component-graph.py` has its `sel4-serial` arm. The
  `pl011-driver`, the `serial-probe` and the `sel4-serial` composition exist, and `serial-device/v2` adds the read
  operation that `serial-device/v1` lacks. That exam grades the port and the driver. It excludes framing and receive buffering beyond one reply per read. The
  serial slice reuses it for the port and writes its own exams for the framer, the adapter, the receive ring and the stock peer.
  This split is an agent default.
- **The read path is new, and the PL011 driver owns it.** The driver polls and returns at most 48 bytes for each read. It
  never waits without a deadline, as `uart16550.rs` already holds for transmit. The adapter holds no receive ring.
  QEMU's `pl011_can_receive` returns the free FIFO slots, so the host holds back the rest and no booted run overruns. A
  ring is not observable under QEMU. A host-only item adds it for a real UART, and it counts an overrun and drops the
  affected frame. The owner chose the adapter before the ring on 2026-12-17.
- **The line is a capability, not ambient.** A composition grants one holder one serial device with `read` and `write`
  rights. The grant follows `serial-device/v1` and extends it in a new version. The wire contract stays a Zutai schema.
  An existing `serial-device/v1` operation does not change.
- **The console and the link do not share a line.** A composition that grants the line to the Zenoh holder grants it to no
  console writer.
- **The framer is judged from upstream bytes.** The exam reproduces frames that `z-serial` 0.2.3 wrote, byte for byte,
  and decodes frames the Rust framer wrote with `z-serial`. A host reference in Python reproduces the same bytes first,
  as `scripts/lib/zenoh_wire.py` does for the codec.
- **The stock peer is built from source.** The peer is `zenoh` 1.0.0 built with `transport_serial`, pinned by hash. It lives
  in a standalone crate outside the root workspace, as `verification/zenoh-xcheck` does. QEMU exposes the guest's UART
  as a host pseudo-terminal for that peer.
- **Fixed mode only.** A serial frame holds at most 1500 bytes. A link on a serial line takes the fixed mode of
  `zenoh-link-limits/v1`, with a batch of at most 1500 bytes. The heap mode and FRAGMENT stay refused on that link.

### Both slices

- **The session is unchanged.** The session machine takes no I/O and holds no transport. A new transport adds a
  `ByteLink` and, for serial, a framer. A change to `zenoh_profile0/session.rs` is out of scope.
- **Authority is exact.** Each transport has its own grant row shape in the system spec. The derived manifest is judged
  before QEMU starts, as `sel4-zenoh-external` is.
- **Every positive assertion has a negative control.** The verification rules require it for a product judge.
- **The architecture page changes with the implementation.** `docs/architecture/zenoh-transport.md` states one TCP
  connection today. The implementation PR for each slice updates its boundary and its limitations.

## Alternatives

- **Serial as a plain byte stream with the 2-byte prefix.** It needs no new framer. A stock `z-serial` peer cannot read it,
  and one lost byte desynchronizes the stream with no way to recover. Rejected.
- **vsock.** It reuses `StreamFramerOf` but needs a new virtio driver. The owner dropped it.
- **TLS terminated in a separate service.** The guest holds no key and speaks plain TCP to a TLS terminator. This moves
  the trust boundary to a new component and leaves the wire between the two unprotected. Rejected for the first slice.
- **QUIC and UDP.** Each needs UDP in the network service, which its page lists as not implemented. Out of scope.
- **Change the pinned wheel.** A new wheel hash re-stales every closure that names it, and no 1.0.0 wheel contains the
  serial feature. Rejected.

## Consequences

- The TLS slice may not be possible today. A probe found no combination that builds and passes `just deny` (see below).
  The first TLS work item holds the slice until one does.
- The serial slice needs four new things: a PL011 driver, a receive path in that driver, a framer, and a source-built
  stock peer. Only the framer is Rust codec work.
- While the TLS dependency check fails, the serial slice proceeds, because the two slices share no code.
- The two slices share no code beyond `ByteLink`, so either can land alone.
- A TLS link carries Zenoh keys and samples under a confidentiality claim for the first time. The exam must judge from a
  capture that the stream holds no Zenoh plaintext.

## What a dependency probe observed

A scratch crate outside the repository, built with the repository's nightly toolchain and its `deny.toml`, gave these
results on 2026-11-23.

| Combination | Build on `aarch64-unknown-none` | `cargo deny` |
| --- | --- | --- |
| `rustls` 0.23.13 with `ring` | Fails: no `getrandom` backend, then no `SecureRandom` for `ring` | Not run |
| `rustls` 0.23.13 with `rustls-rustcrypto` 0.0.2-alpha | Builds with `getrandom` `custom` and `hashbrown` | Refuses: five advisories on `rustls`, five on `rustls-webpki` 0.102.8, and one each on `rsa`, `crypto-bigint` and `paste` |
| `rustls` 0.23.46 with `rustls-rustcrypto` 0.0.2-alpha | Builds, and on `x86_64-unknown-none` | Refuses: `rustls-webpki` 0.102.8 stays in the graph with five advisories, plus `rsa`, `crypto-bigint`, `paste` and the Zlib license of `foldhash` |

`rustls` 0.23.46 clears the five `rustls` advisories. The probe's lockfile still held `rustls-webpki` 0.102.8, `rsa` 0.9.10
and `crypto-bigint` 0.5.5, each with an open advisory. The probe did not try to resolve newer versions of them.

## What a QEMU probe observed

`info qtree` on the pinned QEMU 11.0.1, with two `-serial` options, listed these serial devices.

| Machine | Serial devices | Fits `uart16550-driver` |
| --- | --- | --- |
| `aarch64 virt` | Two PL011, MMIO | No: another register layout |
| `riscv64 virt` | One `serial-mm` 16550, MMIO | Yes, but it is the console UART |
| `x86_64 q35` | Two ISA 16550 at I/O ports `0x3f8` and `0x2f8` | No: the driver maps MMIO, and these are port I/O |

## Not observed

- No exam has run for either slice.
- The device tree of `aarch64 virt` lists a second PL011 at `0x9040000` with `okay` status. Whether the root can bind it
  was not tried. The root's inventory holds only virtio-mmio transports, and `AuthorityInventory::declared` takes a
  single region, so the root needs a change that this record does not size.
- x86 port I/O authority was not checked, because the platform is no longer x86.
- The `is_reliable` value that upstream returns for `serial` was not read, so the effect of a lossy line on `FRAME`
  reliability is unresolved. The serial work item must settle it before any claim about delivery.
- Whether `zenoh` 1.0.0 with `transport_serial` accepts a pseudo-terminal that QEMU exposes was not tried.
- Whether `rustls` builds for the seL4 JSON targets was not tried. Only `aarch64-unknown-none` and `x86_64-unknown-none` were.
- A TLS handshake was not run. A build shows that the crate compiles and nothing more.

## Revisit when

- the network service carries UDP, which reopens QUIC and a datagram Zenoh link;
- a calendar-time source lands, which replaces the fixed validation time;
- a combination of crates builds `no_std` and passes `just deny`, which releases the hold on the TLS slice.

## References

- [`zenoh-profile0-transport.md`](zenoh-profile0-transport.md), [`zenoh-link-limits.md`](zenoh-link-limits.md),
  [`zenoh-external-listener.md`](zenoh-external-listener.md)
- [`../architecture/zenoh-transport.md`](../architecture/zenoh-transport.md)
- [`../../components/lib/src/uart16550.rs`](../../components/lib/src/uart16550.rs),
  [`../../components/proto/src/serial_device.rs`](../../components/proto/src/serial_device.rs)
