# Time, waiting, scheduling, and lifecycle

These mechanisms share one rule: generation data declares policy and authority;
`slime-root` enforces the small mechanism it owns; userspace decides what the
system should do.

## Clock and timers

`contracts/clock-authority/v2/` independently declares timer-use,
simulated-read, and simulated-advance authority per holder. Omission is denial.
Timer authority includes a live-timer quota and the Notification badge used for
expiry, so timer delivery joins the existing userspace wait path.

Reading the monotonic counter and its rate needs no authority
([decision](../decisions/ambient-clock-reads.md)). On AArch64,
`slime_rt::monotonic_read` and `monotonic_frequency` read `CNTPCT_EL0` and
`CNTFRQ_EL0` in the calling thread, and that counter is the one the root's
timers count. On RISC-V and x86_64 the root's clock is a device register, and
the root answers `CLOCK MONOTONIC READ` and `CLOCK RATE READ` for every task
through the `lifecycle` service. Generation right bit 26 is retired, and the
decoder refuses a v1 table.

A Raspberry Pi 5 image built with `--system-timer` is the exception on AArch64.
Its root counts the BCM2835 system timer, and its components ask the root
through the same two operations. See [the system-timer image](#the-system-timer-image).

`slime-root/src/clock.rs` serves the logical clock operations and
`slime-root/src/platform_timer.rs` owns the platform timer mechanism. The service
grants semantics, not exclusive register access. On current AArch64 profiles the
kernel enables EL0 physical counter and timer registers globally because the root
programs that timer from EL0; hostile native code could disrupt the timer
registers. Closing that wall requires a kernel/platform change, not a contract
claim.

### The system-timer image

`scripts/build/build-sel4.py --platform bcm2712-rpi5 --system-timer` builds an
image in which no EL0 program names a generic-timer register. That is the
first two parts of the second prerequisite of the
[verified kernel profile](../decisions/verified-kernel-profile.md). The third
part is open: a component of this image asks the root for the time, and the
prerequisite asks for a read-only mapping of the timer's counter page.

| Part | What it does |
|---|---|
| Builder | Sets `SLIME_SYSTEM_TIMER=1` for every build of the image. Names the image and its identity with the suffix `-system-timer`. Refuses the flag for another platform, and refuses the variable from its own environment. |
| Root | Maps the timer page at `0x10_7c00_3000`. Counts the 64-bit counter at 1 MHz. Takes compare channel 3, interrupt 99. |
| Component | `slime_rt::monotonic_read` and `monotonic_frequency` call `CLOCK MONOTONIC READ` and `CLOCK RATE READ`. |

The compare channel matches the low 32 bits of the counter, and its match bit
is level-triggered. The root handles both facts:

- A deadline more than one wrap ahead is installed one wrap ahead. One wrap is
  71.6 minutes.
- The channel has no enable bit. A disarmed channel is parked one wrap ahead.
- The acknowledgement of a wake reads the match bit and the counter. A match
  while the counter is short of the armed deadline installs that deadline
  again, which clears the match. A match at or past the deadline stays, so the
  root services it.

No gate boots this backend: QEMU `virt` has no such device. `just
rpi5_system_timer_image_check` reads the EL0 programs of two such images and
finds no access. The host tests check what the backend writes to a page of host
memory. Whether the timer works on the board is an operator's observation, and
no record of one exists. The kernel of the image still exports the generic
timer; only the verified profile removes it.

Already-decided one-shot expiries must reach their declared badges even when a
later platform step or IRQ acknowledgement fails; cancellation delivers nothing
and termination reclaims live timers. Timer wakes do not consume the bounded
component-request iteration count, and absent authority remains distinguishable
from malformed requests.

The root prints `SLIME_CLOCK served` once per task and label and `SLIME_CLOCK
refused` once per task, label and class; it prints a payload DMA line and its
frame lines once per direction. Each later occurrence is counted, and one
`SLIME_ROOT diagnostic repeats clock_served=N clock_refused=N io_device_read=N
io_device_write=N` line precedes `SLIME_GRAPH served`. Under QEMU TCG every UART
byte is a trapped write on the one CPU, so a line per operation stalled the whole
graph. The key tables hold 256 entries each; a full table prints the line, so a
key is never hidden (`slime-root/src/graph_runtime/services/diagnostic_once.rs`).

## Console records

The console dispatcher prints each component write as one record, and a root
line can be printed between two records. A component therefore writes each
line in one call. Rust components build a dynamic line in
`slime_rt::console_line::Line` and submit it with `emit`; a fixed line is one
byte literal that ends in a newline. C components write through
`slime_line_write`, which collects bytes until a newline, and call
`slime_line_flush` for a partial line such as a prompt or an echoed key. The C
runtime's `slime_debug_write` sends up to 1024 bytes as one record through the
thread's transfer window, so a C line is no longer split into 16-byte
messages. `scripts/lib/console_lines.py` refuses any other form in tracked
component sources.

A `Line` that overflows its capacity or is not UTF-8 is dropped whole rather
than printed in part. The console relay component therefore no longer forwards
a non-UTF-8 message to the root's refusal path.

`just console_record_check` holds record ownership. It forces the root and the
console dispatcher to contend in the actual source on the host, then boots the
local network composition twenty times. The host contention is the evidence that
a record is not split. The twenty boots are a regression check. Neither covers
an SMP or MCS kernel, a producer at another priority, or output the kernel
itself prints.

### Where the bytes go

Every record of the root and of the console dispatcher leaves through
`diagnostic::write` in `slime-root/src/diagnostic.rs`. The target profile
decides where that function sends the bytes.

| Target profile | Before the install | After the install |
|---|---|---|
| `aarch64-sel4-qemu-virt` | the kernel's debug console | the root's own PL011 |
| every other profile | the kernel's debug console | there is no install |

On QEMU `virt`, `main` maps the machine's PL011 at `0x09000000` right after the
metadata bootstrap and calls `diagnostic::install`. From then on the root
writes each byte of a record to the UART's data register, once the transmit
FIFO has room. The kernel's debug console receives none of those bytes. The
root sends a carriage return before each line feed, as the kernel's console
does, so the bytes on the serial line do not depend on the route.

The root can map a device page only after its allocator and its metadata
exist. The records of that bring-up therefore still pass through
`seL4_DebugPutChar`: one boot of the local composition prints 81 of them. A
kernel that cannot print would lose them.

The panic report of the root and of `sel4-root-task` does not pass through
`diagnostic::write`. It still reaches the serial line through the kernel's
debug console, before and after the install, and such a kernel would lose it
too.

The root retypes a device page once in a boot. The interactive product reads
its keyboard through the mapping the console installed.

The root changes no setting of the UART. The loader configured the line.

`just root_console_check` holds the route. It compiles the actual
`diagnostic.rs` on the host against a register page and a kernel sink that
counts bytes. It audits the one install call in the root's sources. It judges
the raw serial bytes of one boot. No boot can tell the two routes apart,
because both put the same bytes on the same UART.

## Wait sets

Wait sets are userspace, implemented by `components/runtime/src/wait_set.rs`
over one seL4 Notification plus explicit endpoint drains. The generation's
`contracts/wait-set/v3/` resource maps badge bits to source kind and the waiter's
own drain slot. The root exposes only a self-scoped read of those declared
entries and signals declared timer, supervision, or interrupt badges. Version 2 adds the
`device` kind: a driver's completion signal, sent through a declared peer binding
on the waiter's Notification and, like a timer, naming no drain slot, because the
waiter reads device state it already owns. Version 3 adds the `interrupt` kind.
Its drain slot holds the waiter's own interrupt source, and no declared peer
signals its badge. Root admission accepts an interrupt row only when its drain
slot holds an interrupt source granted to the waiter itself, and refuses a
second row on the same slot, so one arrival is one wake. The root signals the
row's badge when that line fires, and only while the drain slot still holds the
interrupt source; the wake adds no authority. [Interrupt
dispatch](io-substrate.md#interrupt-dispatch) states the root's side.
The waiter cannot derive this mapping itself: peer badges come from the
signaller's slot, while timer badges are independent contract data. Each badge
belongs to exactly one source; a supervision wake requires the waiter's declared
slot still to hold authority over the terminated task and adds no authority.

Notification badges coalesce, so they mean readiness, not event counts. A waiter
drains every ready source. Simultaneous bits dispatch in ascending badge order;
that tie rule is contract data and makes the same readiness produce the same
sequence across boots. A waiter may register at most nine sources, matching the
widest admitted fabric wait set.
Duplicate or undeclared badges and over-budget dispatch are refused without
poisoning the waiter; an unnamed instance has no sources. Fixed source tables
and badge deduplication bound the ready queue without allocation or a root-owned
wait set, ready queue, or source registry.

## Scheduling class

`contracts/scheduling-class/v1/` declares three assignable classes — foreground,
normal, and best-effort — and maps each to an exact seL4 TCB priority. It may also
declare a spawner-to-child promotion edge with a ceiling. The promotion right
rides on the child's supervision capability; self-promotion and promotion of a
non-owned task are refused.
Promotion above the declared ceiling or to the distinct `undeclared` class is
refused without changing class. Class and explicit thread priorities must agree,
including inherited worker priorities; an unnamed instance retains the root's
child priority rather than being reported as normal.

A class controls ordering only. The pinned kernels use `KernelIsMCS OFF`, so no
CPU time budget or period exists to charge. Generation schedule records must keep
`budget_us` and `period_us` zero; both readers reject nonzero values. Conserved
CPU accounts are not a current capability.
Higher-class progress must not depend on denying a best-effort worker all CPU.

## Lifecycle and supervised restart

`contracts/lifecycle-policy/v1/` declares the admitted transition graph,
per-instance restart causes and attempt bounds, backoff, health dependencies,
and parameter read/write authority. `slime-root/src/lifecycle.rs` and the task/
supervision mechanisms record terminal state, enforce transitions and restart
admission, and reclaim the old task. They do not decide to restart it.

A userspace supervisor holds the supervision capability, waits through the clock
service, chooses whether policy calls for another launch, and spawns a fresh
instance. Attempts survive task identities, backoff is checked against the
monotonic clock rather than a spin count, and exhaustion enters the declared
terminal state. Fresh construction prevents stale capabilities, mappings, and
resource charges from surviving a restart.
Parameter values and the last terminal cause also persist per instance;
task identities are never reused, and a replacement derives its
lifecycle entry state, class, and quota from the generation. The root refuses
first spawn until health dependencies reach their declared states, refuses early
or exhausted restart attempts, and leaves state unchanged on an undeclared
transition.

Parameter read and write are independent holder-to-subject authorities; omission
denies even self-access, and absent authority is distinguishable from an unset
key. Predecessor handles are refused after replacement.

The currently reachable terminal causes are exit, fault, and declared
unhealthiness. Timeout and native-endpoint peer-death are not declared causes
because no current mechanism produces them.
These terminal causes remain distinguishable.

## Declared instance lifetime

`contracts/instance-lifetime/v1/` names the instances a composition declares
`resident`. Every other instance is `bounded`. The component spec carries the
default, and a placement or instance record overrides it, as `health` does. The
root treats a resident instance's exit as a failure, never as completion:

- A resident required instance that exits, with any status, ends the graph.
- A resident optional instance that exits is recorded as unhealthy, which is
  the outcome its supervisor reads.
- A resident instance never counts as completed, so a graph holding a live
  resident required instance certifies with it counted live.

A component reads its own lifetime through `LIFECYCLE LIFETIME READ`
(`slime_rt::lifetime()`). No operation stops a resident instance on purpose,
so a composition that shuts an instance down declares it bounded. The rationale
is in [the decision record](../decisions/instance-lifetime.md).

## Declared table readers

The root serves seven generation tables to a declared reader, and it holds no
component name for them. `contracts/resource-reader/v1/` pairs a table with an
instance that may read it.

| Table | Reader the builder declares |
|---|---|
| `entropy-authority/v1` | the instance named `entropy-service` |
| `zenoh-service-grants-table/v1`, `zenoh-service-limits/v1` | the instance named `zenoh-service` |
| `network-destination/v1`, `network-interface/v1`, `network-application/v5` | the instance named `network-service` |
| `block-authority/v1` | every instance of the executable `virtio-blk-driver` or `xhci-driver` |

- **Builder.** `build_resource_readers` in `scripts/build/generation_resources.py`
  holds the five names. It writes one row for each table the generation carries
  and each instance that reads it. It writes no object when no row remains, and
  no manifest lists the object.
- **Admission.** The root refuses a second reader table, a table that does not
  decode, and a row that names no declared instance.
- **Read.** `ipc::is_declared_reader` answers each read from the table. A
  generation without the table has no reader, so a generation that an older
  builder wrote serves none of the seven tables.

A row grants the read alone. The root still serves a block reader only the rows
of the device in its `ioResourceBudget` row.

`just resource_reader_builder_check` holds the builder to the table above, and
`just root_size_check` counts the string literals that name a product component
in the root and the crates it decodes with. The count is 0.

## Graph arrival ceiling

The root's graph service loop counts component arrivals. In a finite plane it
stops after 131072 of them, as a livelock watchdog. A product generation has no
ceiling, because its resident graph keeps producing arrivals for its whole life.

A finite plane that needs a longer run declares `graphArrivalCeiling` in its
system spec. The builder carries it as the `contracts/graph-arrival-ceiling/v1`
resource object, and only when it is declared:

- A declared ceiling is above 131072 and at most 2^30 arrivals.
- Admission refuses a malformed ceiling, a second ceiling, and a ceiling on a
  product generation.
- The root serves the declared count and prints `SLIME_GRAPH
  arrival-ceiling=N` before it serves. A generation that declares no ceiling
  prints nothing new and keeps 131072.

## Recording and determinism

`contracts/recording-policy/v1/` binds declared record/replay participants to one
bounded stream. Admission joins that policy with the generation's complete
rights classification. A deterministic participant cannot hold an unrecorded
input authority except for the exact declared grant carrying its recording.
The same restriction applies to imported authority at runtime, not only launch
admission; missing or unbound recording grants and unnecessary recorder
exemptions are refused, and rights joins include executable grants.

Clock reads, timer expiries, lifecycle transitions, outputs, and fabric traffic
share one typed trace order; every right has an explicit determinism
classification. The bounded, allocation-free replay stream is validated whole
before exposing input, refusing truncation, reordering, excess capacity, and
arbitrary terminal-flagged resource records as stream openers.

Replay compares typed outputs, recorded reads, lifecycle transitions, and timer
identities field by field; hardware instants are recorded, range-checked inputs,
not cross-boot output-equality requirements. A refused step leaves its cursor
unchanged, and replay never falls back to live clock access.

Determinism is therefore a composition claim under declared inputs and limits.
It is not a scheduler guarantee and does not imply CPU quantity isolation.

## Robot runtime outcomes

The `sel4-robot-runtime` plane produces each call outcome through one
designated request, so no outcome depends on scheduling. The actuator refuses a
command above its declared range, never answers the command `4242`, whose
deadline the broker then expires, and holds the command `4243` without
applying or answering it. The controller withdraws that held request right
behind it, so the broker always forwards the cancellation and the actuator
settles it. An actuator that answered the request on receipt would race the
reply against the cancellation, and the broker would settle the withdrawal
itself whenever the reply won.

## Proposed MCS decision

[`../decisions/mcs-cpu-budgets.md`](../decisions/mcs-cpu-budgets.md) retains the
MCS choice as **proposed**. Current operation remains non-MCS. Enabling MCS is not
a configuration flip: it changes reply handling, adds Reply and scheduling-
context objects, needs per-thread reservation/account ownership and aggregate
admission, and has target-specific assurance consequences.

## Verification

- `just clock_authority_check`
- `just rpi5_system_timer_image_check`
- `just resource_reader_builder_check`
- `just wait_set_check`
- `just scheduling_class_check`
- `just lifecycle_restart_check`
- `just robot_runtime_check`
- `just robot_withdrawn_check`
- `just sel4_gate_control_check` for missing/reordered/failure controls
- `just console_lines_check`
- `just root_console_check`
