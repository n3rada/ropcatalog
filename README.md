# 📖 ropcatalog

`ropcatalog` finds and catalogues ROP gadgets for x86, x64, and 32-bit MIPS exploit development. It reads output from [rp++](https://github.com/0vercl0k/rp), [ROPgadget](https://github.com/JonathanSalwan/ROPgadget), and [Ropper](https://github.com/sashs/Ropper); it does not scan binaries itself.

- Search by instructions, regex, or intent such as `pivot reg`, `copy rax`, or `pop ra`.
- Drop unstable gadgets, bad-character addresses, and duplicates.
- Format addresses for Python, C++, or JavaScript, optionally base-relative for ASLR.
- Give scripts and AI agents bounded JSONL output with stable gadget IDs.

Built during an [OffSec](https://www.offsec.com/) journey for the [EXP-301](https://www.offsec.com/courses/exp-301/) and [EXP-401](https://www.offsec.com/courses/exp-401/) courses.

## Install

Python 3.10 or later is required.

```shell
uv tool install git+https://github.com/n3rada/ropcatalog.git
```

## Usage

Open the REPL on a dump or a directory of dumps, then type `help`:

```shell
ropcatalog libeay32IBM019.txt -b '\x00\x0a\x0d' --offset --style python
```

Or pipe extractor output and run one command:

```shell
ROPgadget --binary ./target | ropcatalog --stdin-module target --command 'pop rdi'
```

| Goal | Commands | Example |
| --- | --- | --- |
| Search text | `?` exact, `/` partial, `.` regex, `memoff` | `? pop rax ; ret` |
| Move a value | `copy`, `copyto`, `save`, `saveto` | `copyto r9` |
| Change a register | `zero`, `neg`, `not`, `inc`, `dec`, `add`, `sub`, `swap` | `neg eax` |
| Access memory | `read`, `writereg`, `writeptr`, `writeimm`, `writebyte` | `writeptr rax` |
| Use the stack | `push`, `pop`, `pushad`, `popad`, `ppr`, `pivot`, `stackaddr` | `pivot reg` |
| Transfer control | `ret`, `jump`, `call`, `syscall`, `transition` | `call rax` |

Append `/v` to keep only volatile registers, or `/n` to include gadgets removed by stability filtering.

Output styles are `plain`, `python`, `cpp`, and `js`. With `--offset`:

```python
rop += pack("<L", ba__target + 0x10001000) # pop eax ; ret [target]
```

### MIPS

MIPS dumps are detected automatically. Commands keep their names and registers can be typed with or without `$`:

```text
pop ra        lw $ra, 0x1c($sp) ; jr $ra ; addiu $sp, $sp, 0x20
call s0       move $t9, $s0 ; jalr $t9 ; nop
stackaddr a0  jalr $t9 ; addiu $a0, $sp, 0x18
```

Checks account for delay slots and for calls that return into the gadget. Byte order is assumed big-endian; pass `--arch mipsel` for little-endian targets. Commands with no MIPS equivalent, such as `swap` or `pushad`, say so.

## Scripts And Agents

Add `--jsonl` and `--limit` for machine-readable, bounded results:

```shell
ropcatalog target.txt --query 'pop rdi ; ret' --jsonl --limit 5 --fields id,address,raw
```

`--batch FILE` runs one request per line: a plain exact query, or JSON such as `{"id":"arg0","command":"pop rdi"}`. Save a parsed catalog with `--catalog-out`, then keep it loaded with `--serve` to answer JSON requests on standard input.

## Filtering

By default, gadgets are removed when they contain:

- conditional or uncontrolled control transfers, such as fixed-target calls (including MIPS GOT calls);
- traps, halts, privileged instructions, or oversized `retn` adjustments;
- on MIPS, branches, jumps in delay slots, or a `jr` before the final transfer.

Results are ranked by instruction count. Commands are targeted checks, not a full execution model; review candidates before use.

## Options

| Option | Description |
| --- | --- |
| `-b`, `--bad-characters` | Exclude addresses containing these bytes, e.g. `\x00\x0a`. |
| `-a`, `--all` | Keep duplicate gadgets. |
| `-s`, `--style` | Output style: `plain`, `python`, `js`, or `cpp`. |
| `-o`, `--offset` | Emit base-relative addresses. |
| `-e`, `--encoding` | Force the input encoding. |
| `--address-kind` | Mark addresses as `unknown`, `rva`, or `va`. |
| `--arch` | Override detection: `x86`, `x64`, `mips`, or `mipsel`. |
| `-c`, `--command` | Run one named command and exit. |
| `-q`, `--query` | Run one exact query and exit; repeatable. |
| `--batch` | Read requests from a file, or `-` for standard input. |
| `--serve` | Answer JSON requests on standard input. |
| `--jsonl` | Emit one JSON object per query. |
| `--limit` | Cap gadgets returned per query. |
| `--fields` | Select JSONL gadget fields. |
| `--artifact-dir` | Write JSONL to per-module files. |
| `--catalog-out` | Save a reusable catalog and exit. |
| `--stdin-module` | Name gadgets read from standard input. |
| `--capabilities` | Print the machine-readable interface contract. |
| `--verbose` | Keep diagnostics in machine-readable modes. |

## Development

See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`DEVELOPMENT.md`](DEVELOPMENT.md), then run `uv run pytest`.

## License

GPL-3.0-only. Use `ropcatalog` only on binaries and systems you own or are authorized to assess.
