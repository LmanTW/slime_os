# Zenoh Profile 0 bounding the frames a link holds for send

**Status:** Proposed
**Related work items:** `01a22cb2-71a1-75bf-9130-d49edbbeff8f` (this decision's exam and implementation).
The sends this window bounds belong to the items `zenoh-qos-priorities` and `zenoh-qos-best-effort`.
[A shared Zenoh service component](zenoh-service.md) rejected reliable delivery with credits.

## Context

A Profile 0 link writes one framed batch into one send slot, and the next pump flushes it. `Link::drain` fills that
slot from a `PriorityQueue`, and `Link::publish_qos` and `Link::publish_best_effort` discard a Drop publication that
finds the slot busy. A reliable publication has no bound of its own. An owner that publishes faster than the stream
takes bytes either meets `SendBusy` on every call or keeps its own queue with no limit on it.

Zenoh 1.0.0 has no acknowledgement for a reliable `FRAME`, and the link has no credit message. The only thing the link
observes about a frame is that the stream took its bytes. A window that counts publications the peer has not
consumed is therefore not possible without a new message, and [the service
decision](zenoh-service.md#alternatives-considered) rejected reliable delivery with credits because a stalled holder
could back-pressure the shared link.

## Decision

The link holds at most `WINDOW` framed batches for send, where `WINDOW` is a const generic of the owner's type and
defaults to 1, the send slot the link has today. A batch counts from the moment the link frames it until the stream
has taken all its bytes. This is back-pressure from the stream. It says nothing about the peer.

1. **The window counts unflushed frames and nothing else.** A frame leaves the window when `flush` has written its last
   byte. The link does not read a peer message as credit, and writes none.
2. **A full window follows the congestion control of the publication, for the two calls that read it.**
   `Link::publish_qos` and `Link::publish_best_effort` refuse a Block publication as `SendBusy` and change nothing.
   They discard any other and count it in `Link::dropped`, and a discarded publication builds no frame, so it spends
   no sequence number. This is the rule they have for the one slot. `Link::publish` and `Link::drain` keep what they
   do for a busy slot: both return `SendBusy` for every congestion control, and `drain` leaves the publication in its
   `PriorityQueue`. The window changes when the slot counts as busy and not what a call does about it.
3. **Frames leave in the order they were framed.** A window of more than one slot does not reorder. A frame holds its
   sequence number from the moment it is built, so the order of the window is the order of the numbers of each lane.
4. **The control batches share the window and keep the refusals they have.** An `INIT`, `OPEN`, `CLOSE`, a keep-alive
   and a reply to the peer take a slot of the same window as a publication, and take the next slot in the order
   frames leave, so a control batch never overtakes an unflushed frame. A control call that finds the window full is
   refused or skipped as it is today with the one slot busy, and the link remembers nothing about it: `Link::close`
   returns `SendBusy` and changes nothing, a keep-alive is not written, and `fail` does not queue its `CLOSE`. The
   owner pumps until a slot frees and calls again. The link reserves no slot for a control batch, because with a
   window of 1 there is no second slot to reserve, and a reservation would be a second buffer.
5. **A window of 1 is the link as it is.** `Link` and every configuration of `zenoh-link-limits/v1` keep `WINDOW = 1`
   and write the bytes they write today.

## Alternatives considered

- **Credit messages on the wire.** A Slime-specific message would bound the frames the peer has not consumed. A stock
  eclipse-zenoh peer would never send one, so the window would not open against it. The service decision rejected the
  same idea for the same reason. It stays rejected.
- **A window over the peer's receive counter.** The link learns a peer's receive progress from nothing in 1.0.0. The
  sequence numbers a peer takes are not reported back.
- **An unbounded queue in the link.** It never refuses, and it grows with the owner's rate. The link holds no heap, so
  it cannot.
- **Leave the bound to the owner.** `PriorityQueue` already bounds what the owner holds before the link. It does not
  bound what the link holds after it, and two owners would size that part twice.

## Consequences

- An owner that publishes faster than the stream takes bytes meets a refusal or a counted drop at a bound it chose,
  not at a bound of one.
- The window protects the stream, not the peer. A peer that reads slowly is not slowed by it, and a frame leaves the
  window when the stream took it, which is before the peer read it.
- A full window can delay a `CLOSE`: the owner pumps until a slot frees, then closes. It cannot lose one.
- The link type gains a const generic and a larger send buffer: `WINDOW` batches of `FRAMED` bytes. The stack and heap
  arithmetic of `zenoh-link-limits/v1` does not move while `WINDOW` is 1. A configuration that wants more needs a new
  version of that contract, which this decision does not plan.
- The exam judges the host link against a scripted stream. No run against a live peer observes the window.

## Revisit conditions

- A stock peer that reports receive progress, or a Slime-only link that may carry a credit message.
- A configuration of the link-limits contract that declares a window above 1.
