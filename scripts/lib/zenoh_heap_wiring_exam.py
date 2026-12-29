"""Judge that the Zenoh service is wired for 8176-byte samples over a heap link.

The service built for 12-byte samples holds a fixed link, an arena on the stack of `main`, and a stack of 49152 bytes, and it
answers every holder with the version 1 server. `zenoh-service-heap-wiring` replaces each. The files hold declarations that no
transcript shows, so they are read as facts, as in `zenoh_lease_start_exam`. A fact shows that a declaration exists and not what
the code does: the booted checks of the same item show the behaviour. This module is the strict half. It fails on the service as
it was and passes only on the wired one, where `zenoh_service_stack_check` and `zenoh_link_v3_reader_check` accept both.

* `main.rs` declares the heap `Link`, `PAYLOAD` of 8176, a stack of 65536 bytes, and the arena, the heap and the stages as
  statics, and no array of them in its frame.
* `SERVICE` is a heap configuration with a batch of 2048 bytes, 8176-byte samples and a stack of 65536.
* `holders.rs` answers each request with the version 2 server, pumps with the heap and drains with it.

The judge is trusted only after it refuses a file set without each declaration, and one that holds each absent one.
"""

from __future__ import annotations

import re

import zenoh_facts as facts
from harness import ROOT

MAIN = "components/services/zenoh-service/src/main.rs"
HOLDERS = "components/services/zenoh-service/src/holders.rs"
LIMITS = "components/lib/src/zenoh_link_limits_v3.rs"
ITEM = ROOT / ".tasks" / "items" / "zenoh-service-heap-wiring.zt"

FACTS: tuple[facts.Fact, ...] = (
    ("heap-link", MAIN, r"^pub type Link<'a, 'b> = LinkOf<Stream<Wire<'a, 'b>>, 2048, 2, 5, 129, 0, 8, 4>;$",
     "pub type Link<'a, 'b> = LinkOf<Stream<Wire<'a, 'b>>, 2048, 2, 5, 129, 0, 8, 4>;"),
    ("built-for-8176", MAIN, r"^pub const PAYLOAD: usize = 8176;$", "pub const PAYLOAD: usize = 8176;"),
    ("stack-65536", MAIN, r"^const STACK_BYTES: u32 = 65536;$", "const STACK_BYTES: u32 = 65536;"),
    ("static-arena", MAIN, r"^static mut ARENA: \[u8; ARENA_BYTES\] = \[0; ARENA_BYTES\];$",
     "static mut ARENA: [u8; ARENA_BYTES] = [0; ARENA_BYTES];"),
    ("static-heap", MAIN, r"^static mut HEAP: \[u8; HEAP_BYTES\] = \[0; HEAP_BYTES\];$",
     "static mut HEAP: [u8; HEAP_BYTES] = [0; HEAP_BYTES];"),
    ("static-stages", MAIN, r"^static mut STAGES: \[\[u8; STAGE_BYTES\]; HOLDERS\] = \[\[0; STAGE_BYTES\]; HOLDERS\];$",
     "static mut STAGES: [[u8; STAGE_BYTES]; HOLDERS] = [[0; STAGE_BYTES]; HOLDERS];"),
    ("service-is-heap", LIMITS, r"^\s*mode: Mode::Heap,$", "        mode: Mode::Heap,"),
    ("service-batch", LIMITS, r"^\s*batch_bytes: 2048,$", "        batch_bytes: 2048,"),
    ("service-payload", LIMITS, r"^\s*payload_bytes: 8176,$", "        payload_bytes: 8176,"),
    ("service-stack", LIMITS, r"^\s*stack_bytes: 65_536,$", "        stack_bytes: 65_536,"),
    ("service-lanes", LIMITS, r"\blane_limits::heap\(", "    lanes: lane_limits::heap(Limits {"),
    ("holders-use-server-v2", HOLDERS, r"\bServerV2<\{ crate::HOLDERS \}>", "    server: &mut ServerV2<{ crate::HOLDERS }>,"),
    ("holders-pump-with-heap", HOLDERS, r"\.pump_with\(handle, now as u64, heap\)", "        let _ = link.pump_with(handle, now as u64, heap);"),
    ("holders-drain-with-heap", HOLDERS, r"\.drain_notices_with\(", "        let _ = over.drain_notices_with(link, heap, arena);"),
)
# Declarations the wired service no longer holds: the fixed link, the arena in the frame, and the version 1 path.
ABSENT: tuple[facts.Fact, ...] = (
    ("fixed-link", MAIN, r"LinkOf<Stream<Wire<'a, 'b>>, 514,", "pub type Link<'a, 'b> = LinkOf<Stream<Wire<'a, 'b>>, 514, 2, 5, 129, PAYLOAD, 8, 4>;"),
    ("arena-in-the-frame", MAIN, r"^\s*let mut arena = \[0u8; ARENA_BYTES\];$", "    let mut arena = [0u8; ARENA_BYTES];"),
    ("stack-49152", MAIN, r"^const STACK_BYTES: u32 = 49152;$", "const STACK_BYTES: u32 = 49152;"),
    ("fixed-service", LIMITS, r"^\s*mode: Mode::Fixed,$", "        mode: Mode::Fixed,"),
    ("holders-pump-without-heap", HOLDERS, r"\.pump\(handle,", "        let _ = link.pump(handle, now as u64);"),
    ("holders-version-1-server", HOLDERS, r"\bServer<\{ crate::HOLDERS \}>", "    server: &mut Server<{ crate::HOLDERS }>,"),
)

CASES = len(FACTS) + len(ABSENT)


class HeapWiringError(Exception):
    pass


def read_file(path: str) -> str:
    try:
        return (ROOT / path).read_text(encoding="utf-8")
    except OSError as error:
        raise HeapWiringError(f"{path} cannot be read: {error}") from error


def check_facts(read=read_file) -> int:
    try:
        count = facts.check(FACTS, read)
    except facts.FactsError as error:
        raise HeapWiringError(str(error)) from error
    for name, path, pattern, _example in ABSENT:
        if re.search(pattern, read(path), re.MULTILINE) is not None:
            raise HeapWiringError(f"{name}: {path} still matches {pattern}")
    return count + len(ABSENT)


def controls() -> int:
    """Each declaration removed in turn, and each absent declaration added in turn, is refused by name."""
    try:
        refused = facts.controls(FACTS)
        corpus = facts.honest_corpus(FACTS)
    except facts.FactsError as error:
        raise HeapWiringError(str(error)) from error
    if check_facts(corpus.__getitem__) != CASES:
        raise HeapWiringError("the honest file set was not accepted")
    for name, path, pattern, example in ABSENT:
        if re.search(pattern, example, re.MULTILINE) is None:
            raise HeapWiringError(f"{name}: its example does not match its own pattern")
        altered = dict(corpus)
        altered[path] = corpus[path] + example + "\n"
        try:
            check_facts(altered.__getitem__)
        except HeapWiringError as error:
            if not str(error).startswith(f"{name}:"):
                raise HeapWiringError(f"{name}: refused at the wrong declaration: {error}") from error
        else:
            raise HeapWiringError(f"{name}: the check accepted a file set that holds it")
        refused += 1
    return refused


def item_pins() -> tuple[int, int]:
    """The case and control counts the item's acceptance fixes for this target, or (0, 0) when the item is not in `.tasks/items`."""
    if not ITEM.is_file():
        return 0, 0
    text = ITEM.read_text(encoding="utf-8")
    block = re.search(r'h\.observedWhere "zenoh_service_heap_wiring_check" \{(.*?)\};', text, re.S)
    if block is None:
        return 0, 0
    cases = re.search(r'h\.count "casesObserved" (\d+)', block.group(1))
    controls_ = re.search(r'h\.count "negativeControlsRefused" (\d+)', block.group(1))
    return (int(cases.group(1)) if cases else 0, int(controls_.group(1)) if controls_ else 0)
