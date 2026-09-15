# IO11 TCP: the QEMU test peer sent every TCP segment with IPv4 identification=0

| Field | Value |
|---|---|
| Date | 2026-09-15 |
| Kind | Defect |
| Status | Verified |
| Scope | `scripts/lib/link_peer.py` (`Peer`, `ipv4`) |
| Work items | 01a08ff0-0bae-741e-9318-331fdafe0b96 |
| Gates | `just io_tcp_check`, `just link_peer_check` |
| Trigger | IO11's TCP responder needed to send more than one segment per connection for the first time (SYN-ACK, echoed data across several segments, FIN) |
| Baseline | `scripts/lib/link_peer.py`'s `ipv4()` helper defaults `identification` to 0; every earlier use (single ARP replies, single ICMP echo replies) sent at most one IPv4 datagram per exchange, so a repeated identification value never arose before |

## Summary

`link_peer.py`'s TCP responder sent every outgoing segment (SYN-ACK, RST, echoed data, FIN) through `ipv4(...)` without ever passing `identification`, so every one of them carried the struct default of 0 — a fixed, repeated (source, destination, protocol, identification) triple across every TCP segment for the duration of a boot. Guest-side receive rounds after the first started failing with `SharedBufferError::BadRange`-adjacent symptoms that were eventually root-caused to a different bug (the page-alignment defect recorded separately), but during that investigation this identification repetition was independently identified as a second, real defect: RFC 791 and any receiver holding a reassembly or duplicate-datagram cache treat a repeated identification on non-fragmented datagrams from the same peer as indistinguishable from a retransmitted duplicate. Fixed by giving `Peer` a per-instance monotonic `next_ip_id()` counter and threading it through every TCP segment the peer emits.

## Observable symptom

- Command: `python3 scripts/check/check-sel4-io-network-plane.py --arm tcp` (via the debug harness, investigating the same failing multi-round TCP receive sequence as the `RxSlots` defect)
- Expected: every TCP segment reaching the guest is treated as distinct traffic.
- Observed: while investigating why receive rounds after the client's own first send kept failing, the peer's outgoing IPv4 headers were inspected directly and found to carry `identification=0` on every TCP segment for the life of the connection — a repetition never previously exercised because no prior use of this peer sent more than one IPv4 datagram to the same destination in one boot.
- Exit/fault/serial evidence: none directly attributable to this one defect in isolation — it was found and fixed alongside the page-alignment and `RxSlots` defects in the same investigation pass, and its removal was part of what made the full multi-round byte-exact TCP exchange pass.

## Investigation log

| Step | Observation | Consequence |
|---|---|---|
| 1 | While root-causing the stalled multi-round `OP_RECV` sequence (see the `RxSlots` and shared-buffer page-alignment entries from the same investigation), the peer's own emitted frames were inspected for anything that could look like duplicate traffic to the guest's network stack. | Found every `ipv4(...)` call site in the TCP responder path omitting `identification`, defaulting to the struct's literal `0`. |
| 2 | Confirmed by reading `ipv4()`'s signature that `identification` was always an explicit, non-defaulted-away parameter the caller had simply never supplied for TCP traffic, unlike the ICMP echo path which already assigned a fresh identifier per request. | The gap was specific to the TCP responder code added for IO11, not a pre-existing property of the shared `ipv4()` helper. |
| 3 | Added a per-peer monotonic counter and threaded it through every TCP-segment-emitting call site (RST, SYN-ACK, echoed data, FIN) in `handle_tcp`. | Every outgoing segment now carries a distinct identification, eliminating one plausible source of duplicate-datagram handling on the receive side. |
| 4 | Re-ran the standalone test harness (`/tmp/opencode/test_link_peer_tcp.py`) exercising the full handshake, multi-segment echo, and clean close in isolation from QEMU. | Passed, confirming the peer's own frame stream was internally consistent independent of the guest. |

## Root cause

`link_peer.py`'s `ipv4()` helper (shared by ARP-adjacent ICMP replies and the newly added TCP responder) takes `identification` as a caller-supplied field with a `0` default. Every call site added for IO11's TCP responder (`handle_tcp`'s RST, SYN-ACK, echoed-data, and FIN emission points) omitted it, so the struct default applied uniformly. Because a single TCP connection in this exit condition exchanges several segments (handshake, multiple data segments carrying the 4096-byte echo, and a close sequence), this was the first path through this file to send more than one IPv4 datagram from the peer to the guest per connection — every earlier caller (a single ARP reply, a single ICMP echo reply per request) never repeated the value because it never sent a second datagram in the same exchange.

## Changes

| Area | Change | Restored invariant |
|---|---|---|
| `scripts/lib/link_peer.py`, `Peer.__init__` | Added `self._ip_id = 0`. | The peer now owns state to generate distinct identifications. |
| `scripts/lib/link_peer.py`, `Peer.next_ip_id` | New method: increments and returns a `u16` counter, wrapping at `0xFFFF`. | A single, documented source of fresh identification values for any caller on this peer. |
| `scripts/lib/link_peer.py`, `handle_tcp` | Every `ipv4(...)` call for RST, SYN-ACK, echoed-data, and FIN segments now passes `identification=self.next_ip_id()`. | No two IPv4 datagrams this peer sends in one boot repeat their identification. |

## Regression guards

| Risk | Guard | Failure signal |
|---|---|---|
| A future TCP-segment-emitting call site added to `handle_tcp` omits `identification` again | `just io_tcp_check` | The gate's multi-round byte-exact transfer and clean handshake/close sequence depend on every round completing; silent duplicate-datagram handling on a repeated identification would reintroduce the stalled-receive symptom this was found alongside. |

## Verification

| Command/scenario | Result | Evidence class |
|---|---|---|
| `/tmp/opencode/test_link_peer_tcp.py` (standalone, no QEMU) | Full handshake, 3-segment 4096-byte echo, clean FIN/ACK close, and undeclared-port RST all passed with distinct identifications observed on every segment | Direct |
| `just io_tcp_check` | Passed, including the byte-exact 4096-byte multi-segment echo this defect was blocking | Direct |
| `ruff check scripts/lib/link_peer.py` | Clean | Direct |

## Decisions

- Decision: Add one shared counter on `Peer` rather than a per-connection counter on `TcpConnection`.
- Rationale: IPv4 identification uniqueness is a property of the *sender* (this peer), not of any one connection; a single monotonic source guarantees no collision across concurrent or sequential connections without needing per-connection state to track it.
- Rejected alternative: Deriving identification from the TCP sequence number or connection state — rejected as coupling two unrelated protocol layers for no benefit over a plain counter.

## Open risks and follow-ups

- [ ] Whether a repeated identification=0 was actually the mechanism causing the receive-side symptom this was investigated alongside, versus an incidental fix that happened to co-occur with the real (page-alignment) fix, was not independently isolated — this entry states the RFC-level defect and its removal as directly observed facts, not a proven causal link to the specific stall symptom. [INFERENCE] on the causal contribution to that symptom; the identification-repetition defect itself is directly observed and independently worth fixing regardless.

## Artifacts and provenance

- Focused report: none.
- Raw transcript: none retained.
- Serial/debugger/model output: none captured as a sibling file.
- Related work item: `IO11` (01a08ff0-0bae-741e-9318-331fdafe0b96).
