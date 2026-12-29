# Out-of-tree components and compositions

This plan owns the design for moving workload components and their compositions out of this repository. Nothing here is
implemented, and no work item exists yet. The counts are from commit `a3fdf34e` on 2026-12-29. Measure again before
you write a work item from this page.

## Conclusion

The operating system repository keeps the mechanism, the base services and the components that test them. Workloads move
to external repositories that build against the component SDK. `mavlink-heartbeat` moves first, as the pilot. Zenoh moves
last, because `slime-root`, the manifest format and the build tools name it today.

## What works today

An external ELF can enter an image. `build-sel4.py` accepts `--component-spec-root` and `--external-component`, and the
component spec binds the ELF by SHA-256. `just external_component_admission_check` covers this path.

An external repository cannot yet hold a composition, and the SDK export fails.

## What moves

| Group | Decision |
|---|---|
| `zenoh-service`, `zenoh-*`, `ros2-demo-*`, `lidar-publisher`, `serial-link-node`, and their ten compositions | Move together, to one repository |
| `mavlink-heartbeat` and `sel4-mavlink` | Move first, as the pilot |
| `robot-*` and `sel4-robot-runtime` | Undecided: the composition also tests the fabric |
| `init`, `console`, `spawn-service`, and the driver, network, fabric and storage components | Stay |
| `components/testkit/` | Stay: these components test `slime-root` and change with it |

The move removes about 11 of 89 compositions. It removes more code: about three quarters of the Rust lines in
`components/lib/src` belong to Zenoh and ROS modules.

## Obstacles

### The SDK export fails

| Failure | Cause |
|---|---|
| `public contract set exceeds 64 entries` | `maxContracts` in `contracts/component-sdk-release/v1/schema.zt` is 64, and the exported crates name 69 contracts |
| `canonicalized prefix does not match the selected exported profile` | The committed `sel4-prefix` snapshot holds `constants_cortex_a73.h`, and the pinned seL4 commit does not |

Only the manual `publish-sdk.yml` workflow runs the SDK gates, so no routine CI run reports these failures. An export with
both failures bypassed built a `console` ELF for `aarch64-sel4-qemu-virt`. That ELF passed the component graph check in
QEMU. No other target profile was tried. Both failures and the QEMU boot were observed on 2026-12-29 at commit
`eb7e519e`.

### A composition cannot live outside the repository

- `scripts/lib/system_spec.py` reads system specs and interface schemas from fixed paths in this repository.
- `SEL4_MANIFESTS` in `scripts/build/build-generation.py` lists selectable compositions by name.
- `scripts/generate/generate-system-image-closures.py` lists external ELF files by name.

### The operating system names Zenoh

- `slime-root` serves the `zenoh_grants_read` operation and decodes the Zenoh grants table and limits record.
- The system spec and the generation manifest hold `zenohGrants` and `zenohLimits` fields.
- `scripts/build/generation_resources.py` encodes both objects and names the `zenoh-service` instance.
- The Zenoh modules live in `components/lib` and `components/proto`, which every component shares.

### The verification moves too

Four Zenoh areas and one LiDAR area under `specs/` hold frozen promises. About 126 `just` targets name Zenoh, ROS 2, LiDAR
or MAVLink. A work item must supersede each promise that leaves this repository.

## Order of work

1. Repair the SDK export, and run the export check in routine CI.
2. Let the build tools read component specs, system specs and contracts from an external repository.
3. Move `mavlink-heartbeat` and `sel4-mavlink`, and boot the external composition in QEMU.
4. Move the Zenoh modules to their own crates in this repository.
5. Replace the Zenoh operation and manifest fields with a generic one. `slime-root` serves authenticated bytes to the
   declared reader and does not decode them.
6. Move the Zenoh group after its interfaces to the operating system stop changing.

Steps 4 and 5 are useful without step 6, because they remove a component's name from `slime-root`.

## Open decisions

- **Contract bound:** raise `maxContracts`, or stop exporting contracts that only tests use, such as `zenoh-stock-*`. A
  higher bound alone fails again when the set grows.
- **Release cost:** the syscall ABI changed after SDK 3.0.0. Each such change forces every external repository to upgrade.
  Decide how often to release before step 6.
- **Evidence:** decide where the evidence of an external composition lives, and which SDK release it names.
