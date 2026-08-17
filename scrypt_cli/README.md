# Scrypt Algorithm Accuracy & Performance Comparison (CLI)

A pure Python implementation of the **Scrypt key derivation / password hashing algorithm (RFC 7914)** compared against Python's built-in `hashlib.scrypt` library.

This repository is lightweight and self-contained with **no frontend or UI dependencies**. Everything runs directly from your terminal.

---

## 📁 Repository Structure

```text
scrypt_cli/
├── main.py              # Master CLI entry script
├── manual_scrypt.py     # Pure Python implementation of RFC 7914 Scrypt
├── inbuilt_scrypt.py    # Native hashlib.scrypt wrapper
├── extract_dataset.py   # Dataset extraction utility
├── passwords.txt        # Dataset of 10,000 passwords
└── results.json         # Automatically generated / replaced on every run
```

---

## 🚀 How to Run

### 1. Run full dataset benchmark (Default: 10,000 passwords)

```bash
python main.py
```

### 2. Run with custom password dataset file

```bash
python main.py --dataset my_passwords.txt
```

### 3. Run a quick subset or change parameters

```bash
python main.py --count 1000 --N 16 --r 8 --p 1
```

---

## 📊 Terminal Output Example

```text
=================================================================
        SCRYPT ALGORITHM COMPARISON: MANUAL VS INBUILT (CLI)        
=================================================================
Input Dataset Path    : 'passwords.txt'
Total Records Count   : 10,000 passwords
Scrypt Parameters     : N=16, r=8, p=1, dkLen=32
Salt Value            : 'scrypt_salt_2026'
CPU Parallel Workers  : 16
-----------------------------------------------------------------
Executing live derivation & accuracy comparison...
Progress: [ 1000/10000] ( 10.0%) | Current Matches:  1000/ 1000
Progress: [ 5000/10000] ( 50.0%) | Current Matches:  5000/ 5000
Progress: [10000/10000] (100.0%) | Current Matches: 10000/10000

=================================================================
                     ACCURACY & PERFORMANCE RESULTS                 
=================================================================
Total Records Evaluated   : 10,000
Exact Byte Matches        : 10,000
Mismatches                : 0
Accuracy Rate             : 100.00%
Wall Clock Benchmark Time : 94.10 seconds
Avg Manual Time / Password: 147.47 ms
Avg Inbuilt Time / Password: 0.47 ms
Manual Throughput         : 6.78 hashes/sec
Inbuilt Throughput        : 2130.06 hashes/sec
=================================================================

[REPLACED] Fresh results saved to 'results.json'
Execution completed successfully!
```

---

## 📄 Output Data (`results.json`)

Every time `python main.py` is executed, `results.json` is **automatically replaced** with the newly computed derivation hashes, accuracy metrics, and timing comparisons.
