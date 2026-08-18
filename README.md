# DC34 badge extraction

Minimal source release for the temporary-Xous route used to recover Key 0 (K0)
and Flag1 from an owned DEF CON 34 badge. It uses the loader's already-published
unsigned first-word foothold, boots a temporary Xous image without selecting
developer mode, reads K0 without a persistent PDDB write, and obtains Flag1
through the keystore IPC bug described in the article.

Read the walkthrough:
[DC34: Badge hackin'](https://andrewmohawk.com/2026/08/16/dc34-badge-hackin/)

## Source status

This repository contains the host extractor, the K0 verifier, and source
reconstructed from the K0/Flag1 Xous changes. It does **not** claim a fully
reproducible firmware build: the exact stage-zero boot shim and its symbol map
were not preserved. The patch and modules derive from the saved final source
changes, with public-facing comments tightened after review; source-to-binary
correspondence has not been proven.

The tested firmware archive is not in Git history or attached to a release while
third-party binary redistribution terms are being cleared. The host tool pins the
reviewed archive and every member by SHA-256; the archive hash is:

```text
31fc5580ee8a03438a004dd2b28512b8f0564f6ac883a159d6f758f37913b328
```

## What is here

- `extract.py` — verifies, installs, captures, and restores the temporary image.
- `k0_oracle.py` — independent RFC 8452 code plus a synthetic K0 confirmation
  vector.
- `patches/xous-core.patch` — reconstructed, non-persisting PDDB K0 path,
  based on xous-core `8964027fff25f8b85d3d3c63933d365ac7614523`.
- `firmware/flag1.rs` and `firmware/extractor.rs` — the new Flag1 IPC and
  structured K0/Flag1 output modules, isolated from the unlicensed upstream
  console source. They target dc34-console
  `bf64e03f019532cca5055fcdbe51977d572e3630` and dc34-api
  `617f0f3dff3cea1e9421d766b19664f5bec9a54b`.

Flag2, the earlier bare-metal OLED route, Gene Mate, brute-force experiments,
captures, badge identifiers, and extracted values are deliberately excluded.

## Host setup

The installer was written for macOS because it binds the badge's USB serial port
to its Baochip update volume with `ioreg` and `diskutil`. Use Python 3.10 or newer.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python k0_oracle.py --self-test
```

No-argument execution prints help even before dependencies are installed.
`--detect-only` reports USB state and the serial needed to pin a later write;
it does not mount the update volume. Neither mode writes the badge.

```sh
python extract.py
python extract.py --detect-only
python extract.py --verify-artifact --archive /path/to/dc34-k0-flags-extractor.zip
```

## Extract and restore

Only run this on a badge you own. Put it in Boot1 update mode, obtain its USB
serial with `--detect-only`, then run:

```sh
python extract.py --install \
  --archive /path/to/dc34-k0-flags-extractor.zip \
  --badge-serial YOUR_BADGE_SERIAL \
  --output /private/tmp/dc34-results.json
```

The tool checks the exact Boot1, loader, archive, UF2 layouts, and physical badge
identity before writing. Every write mode asks you to type the serial again.
The temporary firmware sends the values over its USB serial channel. The host
stores them in a new mode-`0600` JSON file outside this repository without
echoing them to its terminal. After capture, the default flow waits for you to
put the badge back into Boot1, restores the pinned stock loader/Xous/swap, and
verifies the stock runtime.

If a run is interrupted, keep the badge in Boot1 and restore explicitly:

```sh
python extract.py --restore-stock \
  --archive /path/to/dc34-k0-flags-extractor.zip \
  --badge-serial YOUR_BADGE_SERIAL
```

`--leave-installed` is an explicit opt-out from automatic restoration. The tool
will report that restoration is still pending.

## Firmware source

Place `xous-core`, `dc34-console`, `dc34-api`, and this repository beside one
another. Apply the Apache-licensed PDDB patch only to its pinned base revision:

```sh
git -C xous-core checkout 8964027fff25f8b85d3d3c63933d365ac7614523
git -C xous-core apply ../dc34-badge/patches/xous-core.patch

git -C dc34-api checkout 617f0f3dff3cea1e9421d766b19664f5bec9a54b
git -C dc34-console checkout bf64e03f019532cca5055fcdbe51977d572e3630
cp dc34-badge/firmware/flag1.rs dc34-console/src/flag1.rs
cp dc34-badge/firmware/extractor.rs dc34-console/src/extractor.rs
```

The console's reviewed revision has no repository-wide license, so this release
does not reproduce its source as a unified diff. In an `extractor`-gated build,
declare `mod flag1;` and `mod extractor;`, add `keystore-api` with its `gen2`
feature plus `pddb` and `sha2 = "=0.10.8"`, initialize USB serial, and call
`extractor::run(&ticktimer)`. The stripped extractor build must disable the
watchdog because it does not start the stock power-manager thread.

This exposes the recoverable application logic; it cannot rebuild the reviewed
image without the missing stage-zero source and original build environment.

The K0 opcode reconstructs `.System` in a request-local RAM cache. It does not
publish a PDDB mount or call format, create, sync, key-rotation, or storage-write
paths. Legacy key-wrap upgrades can be used in RAM for the read but are not
persisted. Like the upstream mount code it calls, corrupt metadata can still
change in-process state or crash the PDDB service; this is not a claim that every
malformed-storage error path is non-disruptive.

## Credit

The loader foothold and original bare-metal work were published by
[nastea1/dc34badge](https://github.com/nastea1/dc34badge). This repository covers
Andrew MacPherson's different temporary-Xous K0 route and Flag1 IPC extraction.
The badge, Xous firmware, and related upstream code are the work of their
respective authors; see [NOTICE](NOTICE).
