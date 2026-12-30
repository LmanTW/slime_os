# Userspace I/O substrate

## Boundary

Device semantics live in supervised userspace drivers and services. `slime-root`
creates and accounts explicit device, MMIO, interrupt, DMA, shared-buffer, and
supervision authority; it does not parse block, Ethernet, USB, audio, display, or
GPU commands on the product path.

The substrate shares asynchronous lifetime and accounting mechanisms, not one
universal device protocol. Each device class keeps its own Zutai request and
completion schema.

Current owners:

- generic queue/epoch/lease format: `contracts/io-queue/v1/`;
- hardware authority and budgets: `contracts/io-resource/v3/`,
  `contracts/block-authority/v1/`, `boot-contracts/src/io_resource.rs`, and
  `slime-root/src/{device,io_resource,pci}.rs`;
- shared ring adapters: `components/lib/src/`;
- virtio-blk, virtio-net and virtio-rng drivers:
  `components/services/virtio-*-driver/`;
- xHCI driver: `components/services/xhci-driver/`;
- exact network destinations: `contracts/network-destination/v1/`;
- declared network interface/MAC/address: `contracts/network-interface/v1/`;
- declared entropy holders: `contracts/entropy-authority/v1/`;
- service protocols: `contracts/block/v2/`, `contracts/link-device/v1/`,
  `contracts/network-service/v1/`, `contracts/entropy-source/v1/`, and
  `contracts/entropy-service/v1/`.

## Queue, request, and lease semantics

A queue has one client-written cache line and one driver-written cache line,
fixed power-of-two submission and completion rings, an absolute sequence space,
and one driver epoch. A request identity is unique only inside that epoch. Reset,
restart, disconnect, or generation transition advances the epoch so a late
completion from an old driver is rejected.

Requests move through `Queued -> InFlight -> Complete | Cancelled | Reset |
PeerDead`. Terminal state is single-assignment and every terminal answer settles
the request's buffer lease exactly once. Notification badges indicate which ring
must be drained; they do not count events.

A buffer-slice descriptor names shared-buffer identity, lease, offset, length,
and direction. It contains no physical address or IOVA. CPU access through a
`SharedBuffer` and device access through a DMA mapping are independent
authorities. Ordinary service clients never receive raw DMA or MMIO authority.

## Hardware authority and drivers

A driver receives only generation-declared resource capabilities: one device,
exact MMIO subranges, declared interrupt sources, a bounded DMA account, queue
bindings, and supervision. Bounds cover mapping bytes/counts, DMA pages/counts,
interrupt sources, outstanding requests, and buffer loans. Task death and
restart revoke the old resources and charges.

Direct MMIO mapping requires page exclusivity. QEMU's eight 0x200-byte virtio
transports share one 4 KiB granule, so these drivers use bounded mediated
`read32`/`write32`, not direct mapping or page-wide authority. `IRQ_ACK`
(operation 62) acknowledges a pending declared sequence; it does not wait for
hardware arrival. A driver that must wait declares an interrupt wait-set row
([Interrupt dispatch](#interrupt-dispatch)). IO1 checks spoofed/stale authority refusal and opaque DMA
mapping identity rather than exposing the device physical address as a token.
Its fault/restart gate covers live MMIO, IRQ and driver-owned queue DMA
reclamation, charge return and predecessor-epoch refusal. Live-loan payload DMA
and contiguous driver-owned queue DMA both count against the driver budget.

For IO3, IRQ authority is granted and reclaimed, but the device completes before
the line is dispatched: the driver drains the used ring and the gate establishes
no actual interrupt-sequence arrival. It exercises duplex traffic, backpressure,
paused RX replenishment, coalesced-wake draining, malformed-frame/slice refusal
before programming, reset settlement, zero-charge restart and stale TX/RX
completion rejection. Legitimate traffic must not stall or trigger device-input
refusal; adversarial-device behavior is a separate source-proof scope below.

The product's block and link paths are userspace drivers. `virtio-blk-driver`
serves typed block requests over IO0 rings. `xhci-driver` serves one read-only
IO0 ring for a USB stick, as the [BlockDevice stage](#blockdevice-stage) states.
`virtio-net-driver` exposes one bounded `LinkDevice` with duplex queueing and
replenished receive buffers. The
boot selector retains a narrow pre-admission block reader compiled only into
selector images; it is not a root product driver.

All ten block compositions (`sel4-storage`, `sel4-store`, `sel4-rollback`,
`sel4-replay`, `sel4-generation`, `sel4-filesystem`, `sel4-recovery`,
`sel4-transfer`, `sel4-data-volume`, and `sel4-usb-storage`) use
`components/lib/src/block_io.rs` and userspace-driver rings.
Their gates require driver authority, bring-up/release and root DMA reclamation,
not a root block service. The selector reader is `boot_selector_block.rs` under
`#[cfg(slime_boot_selector)]`; the root product has no block command/descriptor
implementation or block-transaction runtime wrapper.

Shared submissions alone authenticate no rights. `contracts/block-authority/v1`
binds one holder and device to one ring, independent read/write bits and a sector
ceiling. Strict `(device, ring)` ordering excludes two holders on one ring;
wildcard holders, device ranges and “all rights” are unrepresentable. The driver
reads its table through the root's identity-gated cursor-paged path (label 69).
The root authenticates the reader and bounds bytes; it interprets no block rights.
IO1's budget supplies a per-instance device ordinal throughout device identity.
Since io-resource v2, a budget entry may also declare one PCI function: its
bus, device and function, and its vendor and device identity. The
[PCI function binding](#pci-function-binding) section states which root binds it.
Since io-resource v3, a budget entry may also declare one MMIO device by kind. The kind
is a number, never an address. A root that binds declared devices maps each kind it
knows to an address it pins itself. Only the qemu-arm-virt product root binds one.
Every other root refuses a generation that declares one at admission. Kind 1 is the
second PL011 of QEMU virt, at `0x0904_0000`. The root binds it after the virtio scan
and the PCI binding, at the budget's device ordinal. The ordinal must equal the next
free inventory ordinal, or the root stops. The root routes no interrupt for it, so an
entry for kind 1 with an interrupt source stops the root. A kind the root does not
know also stops it.
`sel4-recovery` declares a writable recovery disk and byte-identity-checked
read-only guard disk; `sel4-transfer` declares a source and receiver. Each has two
driver instances; read-only refusal belongs to driver ring authority.
`virtio-blk-driver` and `xhci-driver` report the rights their own ring holds
and each request they refuse for them. A gate therefore observes the refusal
from the component that enforces it, not from the refused client.

### Interrupt dispatch

A driver waits for a declared interrupt on its own wait set; the root dispatches
each arrival to it. A source whose waiter declares an `interrupt` wait-set row
gets a dispatch row in the io-resource service. A source without one keeps its
root-private notification, and its driver acknowledges sequences as before.

| Step | Actor | Effect |
|---|---|---|
| Bind | driver | `IRQ_ACK` with prior sequence 0 binds the line to a badged copy of the root's service notification and prints `SLIME_IO irq dispatch`. |
| Arrival | root | The service loop reads a dispatch bit, records the arrival's sequence, and signals the waiter's declared badge. |
| Acknowledge | driver | The driver clears the device's interrupt status, then sends `IRQ_ACK` with that sequence; the root acknowledges the line. |
| Reclaim | root | Driver exit or fault removes the row and prints `SLIME_IO irq summary` with the arrived, acked, and refused counts. |

The root learns an arrival from the kernel alone and reads no device register to
dispatch or acknowledge it. It holds at most four dispatch rows. Each takes one
badge bit from the top four bits of the service word. No task fault badge
reaches them, and a compile-time assertion in
`slime-root/src/graph_runtime/services/io_resource.rs` holds this. The timer
badge, `SIGNAL_BADGE` in `slime-root/src/platform_timer.rs`, is 1, and no
assertion holds it below those bits. A spoofed,
repeated, or early acknowledgement is refused and counted. `just
io_interrupt_wait_check` judges the path on qemu-arm-virt against QEMU's own
trace of the line. The [xHCI driver](#xhci-driver) waits on it; virtio-rng,
virtio-net, and virtio-blk still poll.

### PCI function binding

Only the qemu-arm-virt product root binds a declared PCI function. Every other
root, the boot selector included, refuses a generation that declares one at
admission. A generation declares at most one function; a second one stops the root.

The root binds the function after the virtio scan, at the budget's device
ordinal. `slime-root/src/pci.rs` holds the binding logic and the pinned
qemu-arm-virt facts. The root does these steps in order:

1. It maps the function's configuration page from ECAM at `0x40_1000_0000`.
2. It reads the vendor and device identity before any write. A mismatch stops
   the root with `SLIME_ROOT FATAL pci function=… declared=… found=…`.
3. It sizes BAR 0 and places it at the base of the 32-bit window, `0x1000_0000`.
   The root refuses a BAR 0 larger than four 4 KiB granules.
4. It routes INTx to IRQ `35 + (device + pin − 1) mod 4`.
5. It writes the command register. A budget entry that declares DMA pages gets
   `0x0006`, memory decoding and bus mastering; any other gets `0x0002`, memory
   decoding alone. I/O decoding stays off in both.
6. It prints `SLIME_PCI bind` with the function, identity, BAR, command and IRQ.

Every refusal by `pci::bind` after the identity and bus checks leaves decoding
off. An I/O-space BAR 0 is refused before sizing and keeps its value. A refusal
after sizing (BAR, window or interrupt pin) clears BAR 0, and BAR 1 for a 64-bit
BAR. A root stop after `pci::bind` returns leaves the function placed and
decoding memory.

Only the root reads or writes configuration space; no component receives ECAM
authority. The bound BAR becomes one device with a bank of page regions. Unlike
the virtio transports, no other device shares the BAR's pages, so its driver maps the whole
bank directly. `MAP_MMIO` covers the bank, and teardown unmaps it by device.
`IRQ_ACK` binds the routed IRQ when its sequence is zero. `sel4-io-pci` declares
no DMA account, so its function keeps bus mastering off.
`just io_pci_binding_check` boots the `sel4-io-pci` composition with qemu-xhci,
and a second boot checks that the root refuses a wrong identity.

### xHCI driver

`components/services/xhci-driver` addresses every attached USB device and reads
its descriptors through qemu-xhci on qemu-arm-virt. When the bus holds a hub or
more than one device, it runs the [hub stage](#hub-stage) and configures the
hubs alone. A device alone on a root port takes one of the other stages.
For a boot keyboard the driver then reads one key's press
and release. For a bulk-only mass storage device it reads the device's
identity and its capacity. Without a block client it then reads the first and
last blocks. With one, it serves the stick as a read-only `block/v2`
BlockDevice. The `sel4-usb-xhci` composition gives it the PCI
function's BAR 0, its interrupt source, and one DMA account of four pages in one
mapping. Its budget entry declares DMA, so the root binds the function with bus
mastering on. The driver receives no bus, device, or function number and no IRQ
number.

Every xHCI and USB structure lives in the driver. The root parses no register,
ring, context, descriptor, bulk-only wrapper, or SCSI data. The driver writes
into the controller only the device addresses its own DMA mappings returned.

The driver maps four fixed pages:

| Page | Contents |
|---|---|
| 0 | device context base address array, event ring segment table, control transfer buffer, report buffer |
| 1 | command ring, interrupt endpoint transfer ring, endpoint 0 transfer ring, bulk OUT and bulk IN transfer rings |
| 2 | event ring segment of 64 TRBs, command block wrapper, command status wrapper, output device context |
| 3 | input context of Address Device, then of Configure Endpoint; data stage buffer of 1 KiB |

The driver does these steps in order:

1. It requires the controller halted, resets it once, and runs it once with
   interrupter 0 enabled.
2. It resets the first root port whose PORTSC reports a connection.
3. It issues Enable Slot, then Address Device. Endpoint 0's maximum packet size
   comes from the port speed: 8 bytes at full speed, 64 at high speed, and 512
   at SuperSpeed.
4. It reads the 18-byte device descriptor with one control transfer on
   endpoint 0.
5. It reads the 9-byte configuration header, then the whole configuration, at
   most 64 bytes.
6. It selects a stage. If the device is a hub, or another root port also reports
   a connection, it runs the [hub stage](#hub-stage). A boot keyboard is an
   interface of class 3, subclass 1 and protocol 1 with an interrupt IN
   endpoint. A mass storage device is an interface of class 8, subclass 6 and
   protocol 0x50 with one bulk IN and one bulk OUT endpoint.
7. It runs the [boot keyboard stage](#boot-keyboard-stage) or the
   [mass storage stage](#mass-storage-stage). For any other device it reports no
   boot keyboard and configures nothing.
8. It clears Run/Stop, keeps the interrupter enable, and waits for the halt.

The driver keeps at most one interrupt or bulk transfer queued at a time. Its
event loop keeps only the first event that matches, so a second
queued transfer could complete unseen.

Every command and transfer ring holds 16 TRBs, and its last position always
holds the link TRB. The link TRB returns the controller to the ring's start and
toggles the producer cycle. Its position must not change between passes. A TRB
behind a moved link TRB keeps the cycle bit of two passes ago, and the
controller takes it as new. The driver waits for each command and transfer, so
the controller has consumed every TRB a wrap reuses. A TRB's buffer never
crosses a 64 KiB boundary, so a bulk transfer is one TRB per 64 KiB segment.
The TRBs are chained, and only the last one requests an interrupt.

Every event arrives through the [interrupt dispatch](#interrupt-dispatch). On
each wake the driver clears the interrupter's pending bit, drains the event
ring, releases the event handler through ERDP, and then acknowledges the
arrival. The driver exits with its DMA pages held, and the root's exit reclaim
returns them: a running controller could otherwise write an event into a page
the root had already reclaimed.

QEMU arm-virt has no IOMMU in this profile, so the composition makes no DMA
containment claim. No timeout, controller restart, MSI, or hotplug exists in
any stage.

#### Hub stage

The driver walks the bus depth first and in port order. It finishes every device
behind one port before it reads the next port. For each device it does these
steps:

1. It resets the device's port. For a root port it writes PORTSC. For a hub port
   it sends PORT_RESET to the hub, reads the port status once, and clears the
   reset and connection changes. A port not enabled by that read stops the
   driver.
2. It issues Enable Slot, then Address Device. The slot context names the root
   port and the route string, which holds one hub port in each four bits.
3. It reads the device descriptor and the configuration, and reports both with
   the device's slot, root port, route, speed, address, hub slot and hub port.
4. For a hub, it reads the first 7 bytes of the hub descriptor. It then issues
   Configure Endpoint, whose slot context states the hub and its port count.
   Last, it sends SET_CONFIGURATION and powers every port. It configures no
   other device.

After the last device, the driver reports the device and hub counts, then halts
the controller. Every device keeps its slot until then.

The first device takes the output device context and the endpoint 0 ring of the
fixed pages. When the driver addresses a second device, it maps one slot region
from its DMA account. The region holds one output device context and one
endpoint 0 ring for each slot the controller has. For qemu-xhci's 64 slots and
32-byte contexts it takes 20 pages. The `sel4-usb-hub` budget therefore declares
24 DMA pages in two mappings. In a composition that declares four pages, a
second device stops the driver.

The driver accepts at most five hub tiers and 15 ports on a hub, the limits of
the route string. It refuses SuperSpeed hubs and low-speed devices. It does not
wait for the power-on time a hub descriptor states, and it does not read the
hub's status change endpoint. A block client in a composition whose bus holds a
hub stops the driver, because no stage behind a hub serves storage.

`just usb_hub_enumeration_check` boots one `sel4-usb-hub` image twice. The wide
boot attaches 8 hubs and 50 other devices in three hub tiers. The narrow boot
attaches 2 hubs and 6 other devices, the first of them without a hub. The judge
compares the driver's reports with QEMU's trace, one packet capture per device,
and monitor reads of the controller after the guest finishes. QEMU 11.0.1's
`usb-hub` is a full-speed hub, so the exam observes no high-speed hub and no
transaction translator field. QEMU's trace records no slot context, so the exam
does not observe the hub flag or the port count that Configure Endpoint carries.

#### Boot keyboard stage

1. The driver issues Configure Endpoint for the interrupt IN endpoint, then
   SET_CONFIGURATION and SET_PROTOCOL(boot).
2. It queues one 8-byte interrupt transfer, rings the endpoint's doorbell, and
   reports that the keyboard is ready. It reads the press, which holds one key,
   then queues a second transfer and reads the release, which holds none.

The driver rings the doorbell before the ready report, so the device holds no
report when the transfer first runs.

`just usb_hid_keyboard_check` boots one image three times: a full-speed
keyboard on physical port 2, a high-speed tablet on physical port 4, and a
high-speed keyboard on physical port 3. After a keyboard's ready report and
init's teardown, the harness sends one key through the QEMU monitor. The judge
compares the driver's reports with QEMU's trace, the device's packet capture,
and monitor reads of the controller after the guest finishes. No report
protocol or seat delivery exists.

#### Mass storage stage

1. The driver issues one Configure Endpoint for both bulk endpoints, each on its
   own transfer ring. At SuperSpeed each endpoint takes the burst of its
   SuperSpeed endpoint companion.
2. It sends SET_CONFIGURATION on endpoint 0.
3. It sends INQUIRY for 36 bytes of identity, then TEST UNIT READY. If TEST
   UNIT READY fails, the driver reads the sense data once with REQUEST SENSE and
   sends TEST UNIT READY again.
4. It sends READ CAPACITY(10) and reads the last logical block address and the
   block length. A block length other than 512 bytes stops the driver.
5. With a block client, it runs the [BlockDevice stage](#blockdevice-stage).
   Without one, it sends READ(10) of block 0, then of the last block. It
   reports each block in four lines of 128 bytes, because a console record
   holds at most 1024 bytes.

Each SCSI command crosses the bulk-only transport as two or three transfers.
The driver waits for each transfer before it queues the next:

| Transfer | Endpoint | Bytes |
|---|---|---|
| command block wrapper | bulk OUT | 31, tag 1 for the first command, one higher for each next command |
| data stage, if the command has one | bulk IN | at most one block |
| command status wrapper | bulk IN | 13 |

A failed transfer stops the driver with `[xhci-driver] fail:`. A status wrapper
with a wrong signature or tag also stops it. So does a residue that differs from
the bytes the data stage did not carry. Only the first TEST UNIT READY may
return a failed command status. The driver sends no write, reads one logical
unit, and has no bulk-only reset or stall recovery. In `sel4-usb-xhci` no
component other than the driver receives a block.

`just usb_mass_storage_check` boots one image twice. The first boot attaches a
SuperSpeed stick to xHCI port 3 of eight. The second attaches a high-speed
stick to xHCI port 2 of four, on a controller with no USB3 ports. The SuperSpeed
disk holds 2048 blocks and the high-speed disk 777. Each block starts with its
LBA. The judge compares the driver's reports with QEMU's `usb_xhci_*`,
`usb_msd_*`, `scsi_disk_*`, and GIC trace events, the device's packet capture,
and the disk image the checker writes.
QEMU's capture keeps at most 256 bytes of each transfer's data. The judge
compares the rest of each block through the driver's report and the trace's
disk reads. The judge does not observe the one-transfer wait. A driver that
queues the data stage and the status wrapper before one doorbell leaves the
same capture and trace.

#### BlockDevice stage

The `sel4-usb-storage` composition runs init, `xhci-driver` and the unchanged
`data-volume-probe`. The probe is the driver's one block client. The generation
grants the probe's peer endpoint to the driver at slot 4. Its
`block-authority/v1` table holds one row: ring 0 of the probe, read alone. The
driver's budget differs from its `sel4-usb-xhci` budget in four values:

| Budget | `sel4-usb-xhci` | `sel4-usb-storage` |
|---|---|---|
| DMA pages | 4 | 12: the driver's four pages and the client's eight-page window |
| DMA mappings | 1 | 2 |
| Outstanding requests | 0 | 8 |
| Buffer loans | 0 | 4 |

The driver serves the ring in these steps:

1. Before it starts the controller, it resolves the client's request
   notification. A generation without that binding wires no block client, and
   the driver serves nothing.
2. It receives the ring loan and the data-window loan and maps both. It maps
   the window device-write into its own DMA account, as its second mapping.
3. It reads its ring's rights through label 69 and reports them in its
   `authority` line.
4. After READ CAPACITY(10), it sends the capacity to the client and reports
   `block ready`.
5. It polls the request notification and the peer endpoint. It checks each
   request's shape, then its slice, then the ring's authority, in the order
   `virtio-blk-driver` uses.
6. GEOMETRY returns the capacity. A READ inside the capacity becomes one
   READ(10), whose data stage lands in the client's window at the request's
   slice. Another operation the ring grants gets UNSUPPORTED.
7. At the client's shutdown, it reports its served reads, sectors and
   refusals, replies to the client, and halts the controller.

A request the ring's authority does not grant gets a refusal line, and no
command reaches the device. The root copies the authority table and enforces
no block right.

A served READ(10) fails in one of three ways:

- its status wrapper reports a failed command status;
- its data stage is short;
- a bulk transfer ends with another completion, or the status wrapper is short
  or names another signature, tag or residue.

Each failure gets a device error. The driver then marks the ring dead,
settles every outstanding request, and signals the client's completion and
state notifications. Last, it halts the controller and fails. The death of the
client takes the same path. The driver recovers no failed command.

Two failures do not take that path. The driver exits with `[xhci-driver] fail:`,
answers no request and does not halt the controller:

- a transfer event of a served READ(10) never arrives;
- the storage stage fails before the driver serves.

It serves one ring, one client and one logical unit, with one request on the
device at a time, and it sends no WRITE or FLUSH.

`just usb_storage_block_check` boots one `sel4-usb-storage` image twice. The
first boot attaches a SuperSpeed stick to xHCI port 3 of eight. The second
attaches a high-speed stick to xHCI port 2 of four. Each disk holds a
`contracts/data-volume/v1` volume: the exam's frame store at SuperSpeed, and
the committed frame-store fixture at high speed. The probe validates its volume
through the ring, and the driver refuses its one write. The judge requires each
READ(10) the driver serves to appear once in QEMU's trace, the device's capture
and the disk image, and the three records to agree. Both boots share one
manifest, so the exam does not observe that the driver takes its rights from
the generation.

`just usb_storage_fault_check` boots the same image once, at high speed, with
the fixture volume. QEMU's `blkdebug` driver fails every read of block 2.
QEMU's usb-storage then answers that READ(10) with a failed status wrapper
whose residue is the whole length. The judge requires the device's last
command to be that READ(10), one controller stop after its status wrapper, and
the driver's exit with status 1 to end the graph. The root ends the graph
before the probe prints, so the exam observes neither the client's device
error nor the dead ring. QEMU stalls no endpoint for an honest driver, so the
exam observes no stalled data stage.

### Data volumes

A data volume carries one hash-pinned payload on a disk a run attaches read-only
(`contracts/data-volume/v1`). The payload is a run input, not an image input: no
system-image closure names the disk, so a new recording changes no derivation id.
`scripts/build/build-data-volume.py` writes the one GPT disk image of a frame
store; its GUIDs derive from the payload's SHA-256.

`components/lib/src/data_volume.rs` validates the disk through a block ring in the
contract's order: GPT, partition, volume header, length, padding and payload hash.
It then validates the payload with `frame_store::validate_streaming`, which applies
`FrameStore::parse`'s checks in the same order to a store read where it lies. The
reader holds one sector and one 4 KiB chunk, never the payload. `data_volume::open_store`
validates the same way and keeps the store open: `StoreReader::frame` reads a frame's
index entry again under the checks it passed, and `StoreReader::read` copies a range
of that frame's payload into storage the caller owns. `data-volume-probe`
in `sel4-data-volume` runs it over a ring with read rights only and links no
allocator.

A finite plane's root stops serving after 131072 requests unless the generation
declares a larger [graph arrival ceiling](runtime-authority.md#graph-arrival-ceiling).
One 4 KiB read costs about six, so one boot at the default reads at most about
80 MiB.

A dynamically spawned client receives exactly its generation-declared crossing
grant vector, supplied by init to `drive_probe_plane_with_token`.
`grant_crosses_spawn` and `declared_crossing_grants` in
`slime-root/src/generation.rs` share the dispatcher/host-check rule. Counts come
from declarations, leaving no slot for an undeclared grant.

QEMU uses trusted DMA and makes no containment claim. Physical containment is a
target-specific IOMMU/SMMU qualification and cannot be inherited from an emulator
or another board.

## Network boundary

The network service (exact per-holder destination authority, `LinkDevice`
attachment, smoltcp external and loopback backends, bounded TCP streams, and
the bounded HTTP/DNS client) has its own page:
[network service](network-service.md). It shares this substrate's queue,
epoch, lease, and reset semantics and adds nothing to the hardware authority
model above.

## Entropy boundary

`virtio-rng-driver` holds io-resource authority for one virtio-rng transport
and answers exactly one declared consumer, `entropy-service`, over
`entropy-source/v1`. Without the device every fill is answered `unavailable`;
the driver never substitutes bytes. `entropy-service` reads the generation's
`entropy-authority/v1` rows through `CAPABILITY ENTROPY AUTHORITY READ`, which
the root answers only for a [declared reader](runtime-authority.md#declared-table-readers).
The builder declares the instance named `entropy-service`. The service serves each
row's holder over its own non-transferable `<holder>-entropy` endpoint with
`entropy-service/v1`. Every holder draws from its own HMAC-DRBG; raw device
bytes never leave the service. The decision and its alternatives are in
[entropy authority](../decisions/entropy-authority.md); `just sel4_entropy_check`
is the owning gate.

## Verification

- `just io_queue_check` — queue, epoch, cancellation, and lease behavior;
- `just io_driver_authority_check` — exact hardware authority and reclamation;
- `just io_block_check` — userspace block driver behavior;
- `just io_link_check` — userspace virtio-net/LinkDevice behavior;
- model and Kani targets below — bounded interleavings and selected wire/device
  arithmetic, not whole-substrate correctness.

Physical checks remain owned by the consuming platform plan; no QEMU or model
result completes a device-specific hardware claim.

IO2's block gate establishes read/write/flush/geometry, same-boot readback and
byte-for-byte backing-image flush verification, rights and malformed-request
refusals, identity-safe completions and full-ring backpressure. It does not
establish fresh-boot durability, injected descriptor/timeout/cancellation/reset/
interrupt-loss or coalescing/crash/peer-death settlement, their numeric zero-leak
reclamation, supervised restart with a fresh epoch, or stale-completion injection.
Those remain required by [IO2 acceptance](../plans/io-substrate-qualification.md#io2--userspace-virtio-blk-and-asynchronous-blockdevice-plane);
IO1 or IO3 evidence cannot silently qualify the missing block-driver paths.

### Bounded lifetime and accounting models (IO5)

The models quantify over all interleavings of their **bounded abstractions**;
QEMU gates observe concrete schedules. Neither substitutes for the other, and
there is no machine-checked refinement from these models to the Rust implementation.

- [`io-queue.zt`](../../contracts/io-queue/model/io-queue.zt) models one queue,
  client and driver, three request identities, two ring slots and two epochs.
  It covers submit/take/complete/cancel/drain, reset settlement, peer death and
  epoch advance. Its safety properties are `RingNeverOverwrites`,
  `SingleTerminalAssignment`, `LeaseReleasedAtMostOnce`, `LeaseHeldUntilTerminal`,
  `LeaseSettledOnDrain`, `NoLiveRequestAcrossEpoch` and `EpochStrictlyAdvances`.
  Reachability covers a full ring, cancellation/reset/peer-death settlement,
  a fresh epoch and full reclamation. `EveryLiveRequestSettlesAndReleases`
  requires every maximal path from a live request to reach quiescence without
  a held lease. Stale-completion refusal is not a separate model property;
  `NoLiveRequestAcrossEpoch` carries the honest-model epoch invariant.
- [`io-resource.zt`](../../contracts/io-resource/model/io-resource.zt) models
  one driver/device and two epochs, with one MMIO mapping, one DMA mapping over
  two pages, one IRQ source, one pending acknowledgement and one outstanding
  request. Its safety properties are `WithinDeclaredBudget`,
  `DeathReturnsEveryCharge`, `ReclaimRunsAtMostOnce`, `NoChargeAcrossEpoch`,
  `EpochStrictlyAdvances`, `StaleAckRefused` and `NoAuthorityWithoutDevice`.
  Reachability covers full charging, an in-flight request, a pending ACK,
  fault with charges, zero-charge reclamation and a fresh running epoch.
  DMA mapping accounting is **per region**, charged on its first mapped page
  and returned with its last, not one mapping charge per page.
  `FaultedDriverAlwaysReachesZeroCharges` starts from a faulted driver;
  unconditional eventual return while a driver keeps running is not claimed.
  The checker assumes no fairness: a running driver may map/release forever.

Both models define terminal states as having no successor; deadlock is therefore
unrepresentable by construction, not an independently established runtime property.
They exclude concrete wire layout/sequence encoding, slice overflow, MMIO
subrange arithmetic, page exclusivity versus mediated access and DMA token
opacity. Concrete validators, root host tests and plane gates own those checks;
the I/O Kani harnesses cover the selected wire arithmetic below, not root code.

Source routing: `just io_queue_model_check` and `just io_resource_model_check`.
Each model also owns its expected-counterexample scenarios.

### Bit-precise I/O source proofs (IO6)

[`io_queue_proofs.rs`](../../components/proto/src/io_queue_proofs.rs) specifies
symbolic **all-value** checks under its harness assumptions, not all schedules.
[`verification/io-proofs/Cargo.toml`](../../verification/io-proofs/Cargo.toml)
points directly at the shipped `components/proto/src/lib.rs`, not a code copy.
The harnesses cover:

- slot indexing over `u64` sequences and symbolic admissible power-of-two ring
  depths: bounds and modular reduction; slot distinctness assumes ordered
  sequences less than one depth apart, not a window spanning sequence wrap;
- accepted-header cursor subtraction and occupancy bounds, no excess
  completions, and a nonzero active-driver epoch (wire constants and reserved
  bytes are fixed valid; cursors, state and epoch are symbolic);
- exact mapping size and non-overlapping request/completion ring extents;
- exact agreement between valid completion statuses and terminal states;
- accepted slice bounds without addition overflow and empty/no-lease control
  slices (reserved bytes fixed zero), plus rejection of unknown directions
  with symbolic reserved bytes;
- `Outstanding<2>` single-assignment settlement, retained-lease return,
  duplicate/capacity refusal, no epoch advance while live, monotonic epoch
  adoption, all-or-nothing `settle_all`, repeated-start refusal and foreign-epoch
  lookup refusal, for the operation sequences specified in the harnesses.

`Outstanding` capacity is fixed at **2**, not quantified over const-generic `N`.
The bounded IO5 model supplies an abstract lifetime argument, not a proof for
every concrete table capacity. The harnesses do not symbolically execute full
shared mappings or `Queue::submit`, `take_request`, `complete` and
`take_completion`; header and slot arithmetic are prerequisites, not proof of
those complete paths or of shared-memory ordering. There is no whole-substrate
refinement claim and **no `slime-root` proof**: its resource accounting remains
modelled and plane-observed.

Source routing: `nix develop .#kani --command just kani_io_proofs` (or bare
`just kani_io_proofs` with `cargo-kani` on `PATH`).

Each wire-arithmetic proof must be shown non-vacuous by a breaking mutation.

### Device-input source proofs (IO7)

The `proofs` module in
[`virtio_mmio.rs`](../../components/lib/src/virtio_mmio.rs) covers exactly three
pure functions used by virtio-net:

- `used_descriptor_slot`: accepted device-written `u32` ids are exactly even
  heads below `slots * 2`, in bounds, distinct and round-trippable. Symbolic
  depth is constrained to `0 < slots <= usize::MAX / 2`; head round-tripping
  additionally requires a head representable as `u32`.
- `used_ring_progress`: symbolic `u16` published/consumed indices yield exact
  wrapping distance if it does not exceed the supplied outstanding-chain count,
  otherwise refusal. Idle is zero; zero outstanding chains admit only idle.
- `received_payload_len`: symbolic report/header/minimum/frame lengths enforce
  exact, non-truncated payload size within the offered frame and at least the
  requested minimum, with header-short reports refused. Acceptance is equivalent
  to the declared rule, including header/minimum representability as `u32`.

[`verification/virtio-proofs/Cargo.toml`](../../verification/virtio-proofs/Cargo.toml)
uses that shipped module as its crate root with syscall-backed `component-runtime`
code disabled. These are **not whole-driver or virtio-blk proofs**. They do not
prove `drain_used` invokes every check, the supplied outstanding count is correct,
or `ControlQueue::submit` descriptor/ring writes are correct. Driver integration
is argued from the implementation and exercised by `just io_link_check`, not
machine-checked by these harnesses. No adversarial-device refusal is claimed as
observed on a booted plane; the refusal claims here concern symbolic values only.

Source routing: `nix develop .#kani --command just kani_virtio_proofs`.
