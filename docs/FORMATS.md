# File formats and interfaces

What the parts of the build exchange. `$R` is the run directory, `work/<version>/<input-sha256>/<run-id>`.

JSON Lines files are UTF-8, one object per line, in a fixed order. Rows about the binary carry `v` (1) and the `sha256` of the
unmodified input. Addresses, offsets and words are lowercase `0x` strings; words have 8 digits. Addresses do not include the
ASLR slide. Intervals are half-open. An unknown version, a duplicate or a different input hash is an error.

## Sites

`sites.jsonl` has one row for each word that ARMv8.0 may not be able to run.

```json
{"va":"0x100004818","off":"0x4818","seg":"__TEXT","sect":"__text","word":"0xdac143fe","raw_class":"PAC_xpac","family":"pac","mnemonic":"xpaci","operands":"x30","fields":{"rd":30},"kind":"code","evidence":["ips:+0x4818"]}
```

- `family`: lse, rcpc, rcpc2, pac (`tools/memory`); fjcvtzs, frint, fp16, crc, dot, sha3, sha512 (`tools/numeric`); or unknown.
- `kind`: code, data or unresolved. Only `code` is patched. An unresolved word stays as it is, and the emulator handles it if it runs.
- `ranges.jsonl` lists the address ranges that are code, data or unresolved.

## Emitters

`tools.memory.emit` and `tools.numeric.emit` export `describe(site)`. It returns one of:

- `{"action":"inline","word":int,"rule":str}`: one replacement word.
- `{"action":"stub","words":[...],"fixups":[[index,"B"|"BL",target],...],"helpers":{name:[...]},"rule":str}`: code for a stub.
  A fixup target is `resume` (the site + 4) or the name of a helper.
- `{"action":"trap","rule":str}`: left to the emulator.
- `{"action":"block","rule":str}`: unsafe to change.

## Patch ledger

`patches.jsonl` has exactly one row per site, also for words that stay as they are: `va`, `off`, `out_off`, `old`, `new`, `action`,
`rule`, `resume`, `blocks`, `refs`, `edges`. `layout.json` records the segment layout before and after. `tools.layout verify` fails
on any byte of the output that these two files do not explain; the code signature is outside that check.

## Trap interface

`shim/runtime/ctx.h` defines `struct ipa_ctx`: the registers of the interrupted thread. `ipa_memory(word, ctx)` and
`ipa_numeric(word, ctx)` return 1 (handled), 0 (not recognized) or -1 (unsafe). They change nothing on 0 or -1 and never move the
program counter; the signal handler does that.

## Semantic cases

Each row has `v`, `id`, `family`, `word`, `source`, `initial`, `expected`, `repeat` and `threads`. `initial` and `expected` hold `x`,
`q`, `sp`, `nzcv`, `fpcr`, `fpsr` and `mem` as needed. Registers left out of `initial` get known filler values. Registers left out of
`expected` must not change. The expected values come from a separate model, not from the emulator or the emitters.
