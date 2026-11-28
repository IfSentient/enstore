# enstore

EnStore is a library for placing files into encrypted blocks, which can be written to an arbitrary destination, and being able to list and retrieve said files without having to pull down an entire encrypted volume (only blocks which contain the file being retrieved will be read and decrypted). Adding new files will also only pull and push the necessary blocks. The only place files are ever decrypted is in-memory (unless the decrypted file is written out to a file by the user).

Stores are redundant: blocks are grouped into stripes of `DataShards` data
blocks plus `ParityShards` parity blocks, and every block and index copy
carries a checksum, so a damaged or deleted block is transparently rebuilt
from its stripe on read, and `-verify` / `-repair` (see [Redundancy](#redundancy))
find and fix damage across the whole store.

## Usage
EnStore is a library, but does expose a command-line interface to use as a simple tool. See usage as a library, or as a CLI.

### Library Usage
TODO
### CLI
The CLI can be compiled from source using
```bash
$ cd main
$ go build -o enstore
```
go must be installed to build. Pre-built binaries may be forthcoming.

### CLI reference

```bash
$ enstore [-key HEXKEY | -keyfile PATH] -config CONFIG [-o OUT] ACTION
```

| Flag | Meaning |
| --- | --- |
| `-key` | hex-encoded encryption key |
| `-keyfile` | path to a file whose contents are the hex key |
| `-config` | path to the config JSON file (see below) |
| `-o` | output path, for `-get-file` |
| `-add-file PATH` | **action**: store the file at PATH |
| `-get-file NAME` | **action**: retrieve the stored file NAME |
| `-delete-file NAME` | **action**: delete the stored file NAME |
| `-verify` | **action**: check the store for damage |
| `-repair` | **action**: check the store and rebuild what the redundancy can restore |
| `-upgrade` | **action**: convert a legacy (pre-redundancy) store to the redundant format |
| (no action) | print the stored file names |

Exactly one action flag may be given at a time; giving two is an error (exit
1) before anything is read. Exit codes: 0 success, 1 on any error or, for the
checking flags, on damage — `-verify` exits 1 if it finds any damage,
`-repair` exits 1 only for damage it could not fix. A `-verify` or `-repair`
that reports damage prints one line per damaged, unrecoverable, affected-file
or rebuilt item on stdout, plus a summary line, e.g.

```
damaged data 3f2a…c9 (64 hex chars): enstore: block …: missing
rebuilt 3f2a…c9
verified 4 block(s), 1 damaged, 0 unrecoverable, 1 rebuilt: store DAMAGED
```

An action that succeeds but could only save the index to fewer copies than
`IndexCopies` (a full disk, typically) prints a warning to stderr and still
exits 0: the change *is* stored, only with less index redundancy than asked
for. No index copy at all is an error (exit 1).

### Config

The `-config` file is JSON; omitted fields take their defaults. `storeDir`
and `keyFile` are read by the CLI only; the rest configure the library.

| Field | Default | Meaning |
| --- | --- | --- |
| `storeDir` | `""` (current directory) | where blocks and index copies live (CLI) |
| `keyFile` | `""` | default key file when `-key` is not given (CLI) |
| `BlockSize` | 5242880 (5 MB) | plaintext bytes per block |
| `ChunkSize` | 512 | chunk granularity the index maps for partial reads |
| `IndexFile` | `"index"` | base name of the index copies (`index`, `index.1`, …) |
| `DataShards` | 4 | K, data blocks per stripe |
| `ParityShards` | 1 | M, parity blocks per stripe; `<= 0` disables stripes (blocks are stored framed only, still checksummed) |
| `IndexCopies` | 3 | how many index copies to write; `0` or omitted in a hand-written file means 1 |

Changing `DataShards`/`ParityShards` between writes is fine: each stripe keeps
its own geometry and is verified and repaired by it, never by the current
config.

### Redundancy

**Blocks.** Every block file is a *frame*: a magic prefix, the encrypted body
and a SHA-256 trailer. A frame that fails its checksum, or a block file that
is simply gone, reads as damage — never as plausible garbage.

**Stripes.** New blocks join the current stripe, K data blocks at a time;
when the stripe is full, M parity blocks are written for it (Reed–Solomon,
`klauspost/reedsolomon`). A stripe with at most M damaged blocks — data or
parity — rebuilds them transparently on read, and `-repair` writes the
rebuilt blocks back to storage. More than M losses in one stripe are
`unrecoverable`: reads of files on those blocks fail, `-verify` and `-repair`
name the blocks and the affected files, and exit 1.

**Index copies.** Every save writes `IndexCopies` framed copies of the index
(`index`, `index.1`, …), all carrying the same generation number. On load,
the newest valid copy wins; a copy that is missing, corrupt or stale is
damage, and `-repair` rewrites it from the newest valid one — no key needed.
With `LocalFileReadWriter` all copies live in the same directory, so they
protect against file corruption, not against losing the directory; a custom
`IndexWriter` can spread them over several mounts.

**Check regularly.** Parity only covers what it was computed over. Damage is
silent until a read touches the block, and two losses in the same stripe (the
default M is 1) before one of them is repaired mean data loss. Run

```bash
$ enstore -config store.json -verify    # cheap: reads the whole store once
$ enstore -config store.json -repair    # fixes everything its parity can
```

on a schedule, and restore from your own backup whatever `-repair` reports as
unrecoverable. Redundancy is not a backup.

**Upgrading a legacy store.** Stores written before redundancy (unframed
blocks, a single unframed `index`) keep working unchanged, but without any of
the above: their blocks are unprotected (a corrupt legacy block is garbage,
not damage), and `-verify` only notes this as advice. To convert one, in
place, with no extra disk space:

```bash
$ enstore -config store.json -upgrade
```

Every legacy block is reframed and encrypted with a checksum, parity blocks
are generated, and the index is saved in framed, copied form. The store reads
exactly the same afterwards. `Upgrade` is idempotent and resumable: if it
fails partway (e.g. a block file is unreadable), fix the named problem and
run it again. A legacy store that has *already lost* a block cannot be
upgraded — restore the block from backup first; its other files still read in
the meantime.

**Limits worth knowing.**

- Writes are in place, not atomic. A crash between writing a stripe's data
  and its parity leaves stale parity, which `-verify` reports and `-repair`
  fixes — but if a data block of that same stripe is also damaged at that
  moment, the reconstruction silently returns wrong bytes. The checksum cannot
  catch this (it lives inside the lost block). Atomic temp-file-plus-rename
  writes are planned; run `-verify` often.
- Frames are checksummed, not authenticated: SHA-256 here catches accidents,
  not an attacker who can write to your store.
- Losing *every* index copy loses the file→block map. The CLI refuses to
  operate on a store that has block files but no index copy (restore one from
  backup); the library, given an empty store, starts a fresh index instead,
  so library callers must check for themselves.
- Lowering `IndexCopies` leaves the higher-numbered copies on disk
  un-refreshed; delete the extras by hand. They are otherwise harmless — a
  stale copy is only ever used if every newer copy is gone, and `-repair`
  treats it as damage once `IndexCopies` is raised again.
- Erasure coding needs `K+M` block bodies in memory per stripe (≈50 MB at the
  defaults).
- `-get-file` without `-o` prints a decimal byte list, not raw bytes, and
  `-o` does not truncate an existing (longer) file. Both are pre-existing
  quirks; use `-o` with a fresh path.

TODO
