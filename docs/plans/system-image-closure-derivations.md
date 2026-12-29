# System-image closures as derivations

Steps 1, 2 and 3 of this plan are implemented. This page keeps the one part that is not: a comparison of image bytes
across host classes.

- [Component, system and image](../architecture/component-system-image.md#system-image-closure) owns the current closure
  source, resolver, dirty rule and image attestations.
- [The decision record](../decisions/system-image-closures-as-derivations.md) owns the choice and its alternatives.

| Step | Work item | Gate |
| --- | --- | --- |
| 1. Test-run records and negative build cases name their closure | `01a18732-ad06-744a-85e5-d50c903828f9` | `just system_test_run_reference_check` |
| 2. Closure sources hold locators only | `01a18cca-71e6-74e8-9161-ab2736a67bc1` | `just closure_derivation_check` |
| 3. Attestations in git notes | `01a19619-7518-7e31-b7d0-e7c8a9edcce3` | `just image_attestation_check` |

## Not implemented

An attestation compares output digests within one host class only. A comparison across host classes needs a hermetic
builder, and no work item exists for it.
