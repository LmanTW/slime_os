# IO11 TCP: the second declared destination was admitted and closed by the guest, not refused by the peer as the exit condition requires

| Field | Value |
|---|---|
| Date | 2026-09-15 |
| Kind | Defect |
| Status | Verified |
| Scope | `scripts/lib/link_peer.py` (`TCP_LISTEN_PORTS`, `TCP_ECHO_PORT`, `TCP_REFUSED_PORT`), `scripts/check/check-sel4-io-network-plane.py` (TCP-arm post-transcript assertions) |
| Work items | 01a08ff0-0bae-741e-9318-331fdafe0b96 |
| Gates | `just io_tcp_check` |
| Trigger | Re-reading `IO11`'s own exit-condition text word for word against the implementation, after the production checker's own two independent defects (this document's siblings on ICMP timing and authority-only `OP_SEND`/`OP_RECV`) were both fixed and the checker was passing |
| Baseline | `IO11`'s exit condition text: "...closes it, is refused by the peer on a second declared port, refuses an undeclared destination before any frame leaves..." — three distinct claims about three distinct destinations, only two of which the implementation actually exercised |

## Summary

`IO11`'s exit condition distinguishes two different kinds of refusal for two different destinations: a second *declared* destination that the remote peer itself refuses (a real network-level closed-port response), and an entirely *undeclared* destination that `network-service`'s own local authority check denies before any frame ever leaves the guest. The implementation, as it stood once the checker was passing, only ever exercised the second claim (via `io-network-intruder`, whose destinations are all DNS-resolved names it holds no grant for). `io-tcp-probe`'s second declared destination (port 4243) was in the QEMU test peer's own accepted-port set (`TCP_LISTEN_PORTS = (4242, 4243)`), so the peer answered it with a SYN-ACK like any other connection — the checker's earlier-passing state depended on the guest's own close-before-established-completes timing aborting the connection with a locally generated RST, which happened to produce an RST in the frame ledger for the wrong reason and was never actually "refused by the peer." Fixed by removing port 4243 from the peer's listened-port set, so the peer answers its SYN with a genuine RFC 793 closed-port RST, and updating the checker's assertions to require that specific peer-sent refusal rather than an ambiguous received-RST count.

## Observable symptom

- Command: none directly — found by re-reading `.tasks/items/01a08ff0-0bae-741e-9318-331fdafe0b96.md`'s exit-condition text against the already-passing implementation, not by a failing check.
- Expected (per the work item's own text): the peer itself refuses the second declared destination, distinctly from the guest's own local authority denial of an undeclared one.
- Observed: both declared destinations (4242 and 4243) were in the peer's `TCP_LISTEN_PORTS`, so the peer accepted both with a SYN-ACK; the second connection's eventual RST in the transcript came from the guest's own `close()` call landing on a still-`SynSent` smoltcp socket, aborting it locally — an implementation detail of connect/close timing, not the peer's refusal the exit condition names.
- Exit/fault/serial evidence: none — the checker was passing at this point; this was a conformance gap between passing behavior and the documented claim, not a runtime failure.

## Investigation log

| Step | Observation | Consequence |
|---|---|---|
| 1 | Re-read `IO11`'s own exit-condition sentence structure closely: "...closes it, is refused by the peer on a second declared port, refuses an undeclared destination before any frame leaves..." — three separate clauses, three separate destinations. | Recognized the second clause ("refused by the peer") as a distinct, unaddressed claim from the third ("refuses an undeclared destination... before any frame leaves"), which the existing `io-network-intruder` component already satisfies through its own DNS-named, ungranted destinations. |
| 2 | Checked `io-network-intruder/src/main.rs` and confirmed every one of its destinations is DNS-resolved and none literal-IPv4, so under IO11's own literal-IPv4-only real-socket gate, none of its capabilities could claim a real socket regardless — combined with it holding no grant for any of them at all, satisfying "refuses... before any frame leaves" independently of anything `io-tcp-probe` does. | Confirmed clause three was already correctly and separately satisfied; the gap was specific to clause two, `io-tcp-probe`'s own second destination. |
| 3 | Checked `contracts/system-spec/v1/systems/sel4-io-tcp.zti`'s `networkDestinations` and confirmed port 4243 is in fact a *declared* destination for `io-tcp-probe` (network-service authorizes the connect attempt) — matching "declared" in the exit condition's own wording, but not "refused by the peer," since `link_peer.py`'s `TCP_LISTEN_PORTS` included it and answered with a SYN-ACK like the main destination. | Confirmed the gap precisely: a declared-but-unused destination was being demonstrated, not a declared-and-peer-refused one. |

## Root cause

`link_peer.py`'s `TCP_LISTEN_PORTS` constant was written (during this session's earlier implementation work) to include both of `io-tcp-probe`'s declared destinations, under the working assumption that the second destination's role was merely to prove independent admission ("declared but never used"). `IO11`'s own exit-condition text specifies a stronger, more specific claim for that second destination: the *peer* refuses it, distinct from the guest's own local authority boundary that `io-network-intruder` already separately proves. The implementation satisfied the weaker, self-invented claim instead of the documented one.

## Changes

| Area | Change | Restored invariant |
|---|---|---|
| `scripts/lib/link_peer.py` | `TCP_LISTEN_PORTS` narrowed to `(TCP_ECHO_PORT,)` — only port 4242. Named constants `TCP_ECHO_PORT = 4242` and `TCP_REFUSED_PORT = 4243` added in place of the bare tuple's two literals. | A SYN to port 4243 now falls through to the peer's existing RFC 793 closed-port RST path (`handle_tcp`'s "not in `TCP_LISTEN_PORTS`" branch), which was already implemented for exactly this purpose but never actually exercised until this fix. |
| `scripts/lib/link_peer.py` | Updated the surrounding comments to state the actual distinction: peer-refused declared destination (this file's responsibility) versus locally-denied undeclared destination (`network-service`'s own authority check, exercised by `io-network-intruder`). | Comments describe the mechanism the code now actually implements, not the earlier, weaker interpretation. |
| `scripts/check/check-sel4-io-network-plane.py` | Post-transcript TCP-arm assertions replaced an ambiguous `tcp-fin + tcp-rst >= 2` (received-frame) check with two specific assertions: `ledger.count_received("tcp-fin") >= 1` (the echo-port connection closes gracefully) and `ledger.count_sent("tcp-rst") >= 1` (the peer itself sent a refusal RST for the second destination). | The gate now asserts the exact claim the work item makes, distinguishing a guest-sent frame from a peer-sent one. |

## Regression guards

| Risk | Guard | Failure signal |
|---|---|---|
| The second destination is again admitted by the peer instead of refused | `just io_tcp_check` | `ledger.count_sent("tcp-rst") < 1` fails with "the peer never refused the second declared destination with an RST." |
| The echo-port connection stops closing gracefully | `just io_tcp_check` | `ledger.count_received("tcp-fin") < 1` fails with "the echo-port TCP connection did not close cleanly with the peer." |

## Verification

| Command/scenario | Result | Evidence class |
|---|---|---|
| `just io_tcp_check` | Passed: peer's ledger shows `tcp-rst=1` received (guest side) and the gate's `count_sent("tcp-rst") >= 1` / `count_received("tcp-fin") >= 1` assertions both hold | Direct |
| `ruff check scripts/lib/link_peer.py scripts/check/check-sel4-io-network-plane.py` | Clean | Direct |

## Decisions

- Decision: Keep `io-tcp-probe`'s own `[io-tcp-probe] second destination admitted and closed` marker text unchanged.
- Rationale: The marker describes what the client itself directly observes — its own capability was admitted by `network-service`'s local authority, and its own `OP_CLOSE` call succeeded — both true regardless of what the remote peer did to the underlying TCP handshake. The peer-level refusal is a separate, frame-level fact the checker validates independently via the ledger, not something the client's own marker needs to restate.
- Rejected alternative: Adding a third destination and a third component-level marker to `io-tcp-probe` distinguishing "peer-refused" from "admitted" — rejected as unnecessary; the existing two-destination shape already carries both required distinctions once the peer's own listen set is corrected, and a third destination would duplicate `io-network-intruder`'s already-separate undeclared-destination proof.

## Open risks and follow-ups

- [ ] None identified: this is a closed conformance gap between documented and implemented behavior, verified directly against the exit condition text.

## Artifacts and provenance

- Focused report: none.
- Raw transcript: `/tmp/opencode/io_tcp_transcript_devlog.txt`, captured from the final clean `--arm all` run after this fix; not committed to the repository.
- Serial/debugger/model output: none captured as a repository sibling file.
- Related work item: `IO11` (01a08ff0-0bae-741e-9318-331fdafe0b96).
