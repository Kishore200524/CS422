# CS422 Assignment 2 — RSA Key Extraction via PIN Tool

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

## Build Instructions

## Download and extract Intel PIN

```bash
# Example for PIN 3.31 (adjust version as needed)
wget https://software.intel.com/sites/landingpage/pintool/downloads/pin-3.31-98869-g71afcc22f-gcc-linux.tar.gz
tar -xzf pin-*.tar.gz
export PIN_ROOT=$PWD/pin-3.31-98869-g71afcc22f-gcc-linux
```

## Usage

```bash
chmod +x run_keyfinder.sh
./run_keyfinder.sh -p $PIN_ROOT -b ./leaky_rsa -v
```
| Flag | Meaning |
|---|---|
| `-p <path>` | Path to PIN root directory |
| `-b <path>` | Path to `leaky_rsa` binary (default: `./leaky_rsa`) |
| `-v` | Verify extracted key using `./leaky_rsa -a <key>` |

## Expected Output

```
Your Key is Correct
```

The extracted key is written to **`key.txt`** in the current directory.


