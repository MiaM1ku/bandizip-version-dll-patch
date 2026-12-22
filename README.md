# version.dll — Bandizip edition patch

A proxy for the system `version.dll` that runs in-process before `Bandizip.exe`
starts and redirects the edition decision inside it: the "no licence" path
stores **980 (Professional)** and the string **"PRO"** instead of 152
(Standard) / "STD". Enterprise-only gates stay untouched.

## Supported builds

| Bandizip | `Bandizip.exe` | state |
| --- | --- | --- |
| 7.4.6 | 7.46.0.1 (BuildNo 71822) | supported (original target) |
| 7.47 | 7.47.0.1 | tested |
| 8.03 | 8.3.0.1 | supported |

No per-version data is compiled in: the patch is located in whatever image the
DLL is loaded next to, so a version update needs no code change as long as
Bandizip keeps the same edition machinery (see *How the patch is found*). On any
image that does not match, nothing is written and the DLL is a plain, fully
transparent pass-through.

## Install

Copy `dist/version.dll` next to `Bandizip.exe`.

`version.dll` is not a KnownDLL, so the loader resolves it from the application
directory first; it therefore runs before the EXE entry point and before any of
Bandizip's own code, including its integrity checks. The DLL forwards all 17
exports to the genuine `%SystemRoot%\System32\version.dll`, which it loads from
a copy under the temp directory (the loader matches modules by base name, so
loading `version.dll` again from the application directory would recurse).

## How it works

The edition is one 32-bit word in the application object. Every edition test in
the image is the same inline expression

```
decode(appinfo + EDITION_OFF) = ((x & 0xD5555555) << 1) | ((x >> 1) & 0x55555555)
```

compared against 100 (STD), 1000 (PRO) and 10000 (ENT) — so the stored
representations are 152, 980 and 6944. The word is decided by a single block
that compares the licence's edition string against `L"PRO"` and `L"ENT"` and,
when neither matches, copies `L"STD"` into the global edition string and stores
the Standard edition:

```
lea   rdx, [rip + x]          ; -> L"STD"
...
mov   dword [rXX + N], 98h    ; edition = 152 (STD)
```

Both writes are redirected — the string source to the image's own `L"PRO"`
literal, the store to 980 — so every "is this the free edition?" gate is
bypassed, the Professional gate succeeds, and the edition string used by the UI
and by the updater section becomes "PRO".

Builds may also re-assert the Standard edition later, which a decision-only
patch does not survive. 7.47 and 8.03 both contain a second writer that decodes
the edition word, checks the licence blob and stores 152 again when the licence
is not `"ok"`; in 8.03 it is driven by a timer that only runs while the edition
is *not* Standard, so it fires exactly when the patch has taken effect. Every
such writer for the same field is redirected too.

## How the patch is found

Nothing depends on a version, an RVA or a register. At load time the DLL:

1. takes the image's **unique wide `L"PRO\0"` literal** as the replacement string;
2. treats every `lea r64, [rip+d]` whose target is exactly the wide `L"STD\0"`
   literal as an anchor, and requires a `mov dword [rXX+disp], imm32` with
   `decode(imm) == 100` within `DECISION_WINDOW` (0x80) bytes after it — that
   pair is the edition decision block. Exactly one candidate may exist;
3. reads the **edition field offset** `disp` from that store, and finds the
   **Professional value** from any other store to the same field that decodes to
   1000 (a build that knows about PRO necessarily writes 980) — falling back to
   inverting `decode()` (64K values) when there is none;
4. redirects every other `mov dword [rXX+disp], 152` in a function that carries
   the decode masks (`0xD5555555` / `0x55555555`), plus the field's unique
   `mov dword [rip+X], 152` initial value, whose address is also what the
   run-time self-check reads back.

Everything differs between the versions — 7.x uses edition field `disp` 0x120
with the store 0x13 bytes after the `lea`, 8.03 uses 0x168 and 0x0C — and the
matcher is told none of it. On 7.47 it independently discovers field 0x120 and
the global edition word at RVA 0x31D8B0, the two addresses the original
hand-written 7.4.6 patch had hard-coded.

## Diagnostics

Set `BZPATCH_LOG` to a file path before starting Bandizip:

```
bandizip edition patch
  decision block: lea=0x000000014002bc4a store=0x000000014002bc56 edition offset=0x0000000000000168
  literals: STD -> PRO at 0x0000000140479c98
  edition: 152(100) -> 980(1000)
  re-assertion redirected at 0x000000014007c952
  initial value at 0x0000000140542658 patched
  re-assertion sites: 1
status=patched
runtime: edition=980 decoded=1000 PRO
```

The `runtime:` line is written from the first forwarded `version.dll` call
onwards whenever the edition word changes, so a later downgrade would show up
there. On an unrecognised build the log reports why nothing was patched
(`status=edition decision block not found - not patched`, …).

## Build and test

```
make                 # dist/version.dll  (x86_64-w64-mingw32-gcc)
make check           # structural validation of the artifact
make verify          # run the matcher against ./Bandizip.exe
make emulate         # differential emulation of the edition block (needs unicorn)
```

`make verify` is the interesting one: it runs the independent Python model
(`tools/verify_patch.py`) and the shipped C engine (`tools/engine_test`, the real
`src/version.c` compiled for the host and executed against the image) and
requires both to produce byte-identical patched images, after asserting that the
decision `lea` now loads `L"PRO"`, that the store decodes to 1000 and that no
Standard-edition writer survives.

`make emulate` emulates the real instruction window (from the `lea` to the
store, with calls skipped) on the pristine and the patched image and prints the
edition string and the word each of them commits:

```
pristine  : edition string 'STD'  stored=152 decoded=100  destination=0x400002d68
patched   : edition string 'PRO'  stored=980 decoded=1000  destination=0x400002d68
PASS
```
