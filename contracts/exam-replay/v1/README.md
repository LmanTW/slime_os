# Exam replay index, version 1

A replay bundle holds every input one QEMU exam's judge reads, so a reviewer can run the judge and its
negative controls without a build or a boot. `schema.zt` is the normative form of the bundle's index,
`index.zti`. `scripts/lib/exam_replay.py` writes and reads it.

## Why a contract

A run with `--save <dir>` writes the bundle. A later run with `--replay <dir>`, often in another worktree,
reads it. The index crosses that persistence boundary, so a versioned Zutai contract defines it.

## Fields

| Field | Meaning |
| --- | --- |
| `formatVersion` | 1 |
| `target` | the `just` recipe whose exam saved the bundle; `load` refuses a bundle for another target |
| `files` | one entry per saved file: its `path` relative to the bundle, its length in `bytes`, and its lowercase hex `sha256` |

## Bounds and refusals

`decodeIndex` refuses an index with a field the contract does not name, at the top level or in a file
entry. It also refuses an index outside these bounds:

| Bound | Value |
| --- | --- |
| files | 1 to 64 |
| bytes of one file | at most 64 MiB |
| target | 1 to 64 bytes of `a`–`z`, `0`–`9`, `-`, `_`, `.` |
| path | 1 to 128 bytes, at most 4 segments separated by `/` |
| path segment | not empty, not `.` or `..`, characters as for a target |
| path names | each path once, and no path `index.zti` |

After the index decodes, `load` refuses a bundle in which a named file is missing, has another length or
another SHA-256, or in which a file is not named by the index.

## What a replay proves

A replay tests the judge, not the product. A checker run with `--replay` builds nothing, boots nothing,
and records no observation. A recipe never passes `--replay`.
