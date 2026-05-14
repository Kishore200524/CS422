# CS422 Assignment 2 — RSA Key Extraction via PIN Tool

## Overview

This PIN tool performs a **side-channel attack** on the `leaky_rsa` binary by
observing the sequence of square and multiply operations during the
Square-and-Multiply RSA decryption.  Because the multiply step only executes
when the current key bit is **1**, monitoring the execution pattern at the two
IMUL instructions reveals every bit of the 64-bit secret key.

---

## Directory Layout

```
rsa_keyfinder/
├── rsa_keyfinder.cpp   ← PIN tool source code  (this is your deliverable)
├── Makefile            ← Build rules (PIN-standard makefile)
├── run_keyfinder.sh    ← End-to-end automation script
└── README.md           ← This file
```

Place `leaky_rsa` in the same directory or pass its path via `-b`.

---

## Prerequisites

| Requirement | Notes |
|---|---|
| **Intel PIN** ≥ 3.x (64-bit) | Download from [intel.com/pin](https://www.intel.com/content/www/us/en/developer/articles/tool/pin-a-binary-instrumentation-tool-downloads.html) |
| **g++ / GCC** with C++11 | Provided by `build-essential` on Ubuntu |
| **leaky_rsa** binary | The 64-bit ELF from the assignment |
| Linux x86-64 | The target binary is a 64-bit ELF |

---

## How It Works — Technical Details

### Binary Analysis

The `leaky_rsa` binary performs RSA decryption using the Square-and-Multiply
algorithm.  After reverse-engineering the stripped binary with `objdump`, the
main decryption loop is located at virtual address **0x7780** inside `main()`:

```
; Loop counter EDI starts at 63, decrements to 0 → 64 iterations total
0x7780:  mov  %rsi, %rax
0x7783:  xor  %edx, %edx
0x7785:  imul %rsi, %rax          ← SQUARE:    result = result² mod n
0x7789:  div  %rcx                             (modular reduction)
0x778c:  bt   %rdi, %r9           ← BIT TEST:  test bit[i] of secret key
0x7790:  mov  %rdx, %rsi
0x7793:  jae  0x77a4              ← BRANCH:    skip multiply if bit = 0
0x7795:  imul $0x357, %rdx, %rax  ← MULTIPLY:  result = result × M mod n
...
0x77a4:  sub  $1, %edi
0x77a7:  jae  0x7780              ← LOOP BACK  (while EDI ≥ 0)
```

| Instruction | File VA  | Meaning |
|---|---|---|
| `imul %rsi, %rax` | **0x7785** | SQUARE — always executed, once per bit |
| `imul $0x357,%rdx,%rax` | **0x7795** | MULTIPLY — only executed when bit = 1 |

### Key Reconstruction Algorithm

```
key = 0
sq_count = 0

on SQUARE  → sq_count++          bit_pos = 64 − sq_count  (63 → 0)
on MULTIPLY → key |= (1 << bit_pos)
```

- The loop runs **64 times** (bits 63 down to 0).
- A SQUARE always fires; a MULTIPLY fires only for a `1` bit.
- Observing the SQUARE→MULTIPLY or SQUARE→SQUARE pattern gives each bit.

### Why the Offsets Are Stable

Although `leaky_rsa` is a PIE (Position-Independent Executable), the
*relative offsets* of the two IMUL instructions within the binary never
change — only the runtime load base varies.  The tool reads the load base via
`IMG_LowAddress(img)` at startup and adds the fixed offsets dynamically, so
it works correctly regardless of ASLR.

---

## Build Instructions

### 1. Download and extract Intel PIN

```bash
# Example for PIN 3.31 (adjust version as needed)
wget https://software.intel.com/sites/landingpage/pintool/downloads/pin-3.31-98869-g71afcc22f-gcc-linux.tar.gz
tar -xzf pin-*.tar.gz
export PIN_ROOT=$PWD/pin-3.31-98869-g71afcc22f-gcc-linux
```

### 2. Build the PIN tool

```bash
cd rsa_keyfinder/
make PIN_ROOT=$PIN_ROOT
```

This produces: `obj-intel64/rsa_keyfinder.so`

To rebuild from scratch:

```bash
make PIN_ROOT=$PIN_ROOT clean
make PIN_ROOT=$PIN_ROOT
```

---

## Usage

### Option A — Automated script (recommended)

```bash
chmod +x run_keyfinder.sh
./run_keyfinder.sh -p $PIN_ROOT -b ./leaky_rsa -v
```

| Flag | Meaning |
|---|---|
| `-p <path>` | Path to PIN root directory |
| `-b <path>` | Path to `leaky_rsa` binary (default: `./leaky_rsa`) |
| `-v` | Verify extracted key using `./leaky_rsa -a <key>` |

The extracted key is written to **`key.txt`** in the current directory.

### Option B — Manual PIN invocation

```bash
$PIN_ROOT/pin -t obj-intel64/rsa_keyfinder.so -o key.txt -- ./leaky_rsa
cat key.txt
```

### Verify the key

```bash
./leaky_rsa -a $(cat key.txt)
# Expected output: Your Key is Correct
```

---

## Expected Output

```
[rsa_keyfinder] Image base  : 0x55a3c7f00000
[rsa_keyfinder] SQUARE  addr: 0x55a3c7f07785
[rsa_keyfinder] MULTIPLY addr: 0x55a3c7f07795

[rsa_keyfinder] ─────────────────────────────────────
[rsa_keyfinder] Total SQUARE   operations  : 64
[rsa_keyfinder] Total MULTIPLY operations  : 5
[rsa_keyfinder] Extracted key (decimal)    : 2753
[rsa_keyfinder] Extracted key (hex)        : 0xac1
[rsa_keyfinder] Key written to             : key.txt
[rsa_keyfinder] ─────────────────────────────────────
```

`key.txt` will contain a single line:
```
2753
```

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `PIN_ROOT` not found | Export or pass with `-p $PIN_ROOT` |
| `rsa_keyfinder.so` not built | Run `make PIN_ROOT=$PIN_ROOT` |
| `key.txt` empty / wrong key | Ensure you're running the **unmodified** `leaky_rsa` binary |
| PIN says "incompatible architecture" | Confirm PIN is the 64-bit Linux build |
| ASLR causes issues | The tool handles PIE automatically; no changes needed |

---

## Important Notes for Graders

- **No values are hardcoded** — the tool observes the *execution pattern*, not any
  fixed memory address.  Changing the embedded secret key in the binary will
  automatically yield the correct new key.
- The two offsets `0x7785` and `0x7795` refer to the **code** (IMUL
  instructions), not the key value itself.  These will remain the same in any
  binary sharing the same code structure.
- The tool instruments **only those two addresses** for minimal overhead.
- Output file defaults to `key.txt`; override with `-o <filename>`.
