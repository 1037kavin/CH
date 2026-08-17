"""
Pure Command-Line Interface (CLI) Scrypt Comparison Tool.

Features:
1. Pure terminal output (no web server, no browser, no frontend code required).
2. Evaluates manual pure-Python Scrypt vs inbuilt Python hashlib.scrypt.
3. Automatically overwrites 'results.json' on every run.
4. Prints dataset size, accuracy rate, speed benchmark, and sample derived keys directly in the terminal.
"""

import os
import sys
import time
import json
import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed

from manual_scrypt import manual_scrypt
from inbuilt_scrypt import inbuilt_scrypt

# Fix terminal output encoding on Windows terminals
if sys.platform == 'win32':
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')


def process_single_password(args):
    idx, pwd, salt, N, r, p, dkLen = args
    
    # 1. Manual Scrypt Derivation
    t0_man = time.perf_counter()
    man_hash = manual_scrypt(pwd, salt, N, r, p, dkLen)
    t1_man = time.perf_counter()
    man_time = t1_man - t0_man

    # 2. Inbuilt hashlib.scrypt Derivation
    t0_inb = time.perf_counter()
    inb_hash = inbuilt_scrypt(pwd, salt, N, r, p, dkLen)
    t1_inb = time.perf_counter()
    inb_time = t1_inb - t0_inb

    is_match = (man_hash == inb_hash)
    
    return {
        "idx": idx,
        "password": pwd,
        "manual_hex": man_hash.hex(),
        "inbuilt_hex": inb_hash.hex(),
        "is_match": is_match,
        "manual_time_sec": man_time,
        "inbuilt_time_sec": inb_time
    }


def main():
    parser = argparse.ArgumentParser(description="CLI Scrypt Comparison Tool: Manual vs Inbuilt hashlib.scrypt")
    parser.add_argument("--dataset", type=str, default="passwords.txt", help="Path to input dataset text file (default: passwords.txt)")
    parser.add_argument("--count", type=int, default=None, help="Limit number of passwords to evaluate (default: process all in dataset)")
    parser.add_argument("--N", type=int, default=16, help="Scrypt CPU/Memory cost parameter N (default: 16)")
    parser.add_argument("--r", type=int, default=8, help="Scrypt block size parameter r (default: 8)")
    parser.add_argument("--p", type=int, default=1, help="Scrypt parallelization parameter p (default: 1)")
    parser.add_argument("--dkLen", type=int, default=32, help="Intended key length in bytes (default: 32)")
    parser.add_argument("--salt", type=str, default="scrypt_salt_2026", help="Salt string (default: scrypt_salt_2026)")
    parser.add_argument("--output", type=str, default="results.json", help="JSON output results file (default: results.json)")

    args = parser.parse_args()

    if not os.path.exists(args.dataset):
        print(f"Error: Dataset file '{args.dataset}' not found!")
        sys.exit(1)

    print("=" * 65)
    print("        SCRYPT ALGORITHM COMPARISON: MANUAL VS INBUILT (CLI)        ")
    print("=" * 65)

    # Read dataset
    with open(args.dataset, 'r', encoding='utf-8', errors='replace') as f:
        passwords = [line.rstrip('\r\n') for line in f if line.rstrip('\r\n')]

    if args.count and args.count < len(passwords):
        passwords = passwords[:args.count]

    total_passwords = len(passwords)
    salt_bytes = args.salt.encode('utf-8')

    print(f"Input Dataset Path    : '{args.dataset}'")
    print(f"Total Records Count   : {total_passwords:,} passwords")
    print(f"Scrypt Parameters     : N={args.N}, r={args.r}, p={args.p}, dkLen={args.dkLen}")
    print(f"Salt Value            : '{args.salt}'")

    max_workers = min(os.cpu_count() or 4, 16)
    print(f"CPU Parallel Workers  : {max_workers}")
    print("-" * 65)
    print("Executing live derivation & accuracy comparison...")

    work_items = [(i, pwd, salt_bytes, args.N, args.r, args.p, args.dkLen) for i, pwd in enumerate(passwords)]
    
    start_total_time = time.perf_counter()
    
    results = [None] * total_passwords
    matches = 0
    total_manual_time = 0.0
    total_inbuilt_time = 0.0
    processed_count = 0

    with ProcessPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(process_single_password, item): item[0] for item in work_items}
        
        for future in as_completed(futures):
            res = future.result()
            idx = res["idx"]
            results[idx] = res
            
            if res["is_match"]:
                matches += 1
            total_manual_time += res["manual_time_sec"]
            total_inbuilt_time += res["inbuilt_time_sec"]

            processed_count += 1
            if processed_count % 1000 == 0 or processed_count == total_passwords:
                pct = (processed_count / total_passwords) * 100
                print(f"Progress: [{processed_count:5d}/{total_passwords:5d}] ({pct:5.1f}%) | Current Matches: {matches:5d}/{processed_count:5d}")

    end_total_time = time.perf_counter()
    wall_clock_time = end_total_time - start_total_time

    accuracy = (matches / total_passwords) * 100.0
    avg_manual_ms = (total_manual_time / total_passwords) * 1000
    avg_inbuilt_ms = (total_inbuilt_time / total_passwords) * 1000

    manual_hps = total_passwords / total_manual_time if total_manual_time > 0 else 0
    inbuilt_hps = total_passwords / total_inbuilt_time if total_inbuilt_time > 0 else 0

    print("\n" + "=" * 65)
    print("                     ACCURACY & PERFORMANCE RESULTS                 ")
    print("=" * 65)
    print(f"Total Records Evaluated   : {total_passwords:,}")
    print(f"Exact Byte Matches        : {matches:,}")
    print(f"Mismatches                : {total_passwords - matches}")
    print(f"Accuracy Rate             : {accuracy:.2f}%")
    print(f"Wall Clock Benchmark Time : {wall_clock_time:.2f} seconds")
    print(f"Avg Manual Time / Password: {avg_manual_ms:.4f} ms")
    print(f"Avg Inbuilt Time / Password: {avg_inbuilt_ms:.4f} ms")
    print(f"Manual Throughput         : {manual_hps:.2f} hashes/sec")
    print(f"Inbuilt Throughput        : {inbuilt_hps:.2f} hashes/sec")
    print("=" * 65)

    print("\nSample Derived Keys Comparison (First 5):")
    print("-" * 65)
    for sample in results[:5]:
        status_text = "MATCH [OK]" if sample['is_match'] else "MISMATCH [ERR]"
        print(f"#{sample['idx']+1} Password: '{sample['password']}' [{status_text}]")
        print(f"   Manual Scrypt  : {sample['manual_hex']}")
        print(f"   Inbuilt Scrypt : {sample['inbuilt_hex']}")
    print("-" * 65)

    # Save output to JSON on every run (overwrites automatically)
    run_output = {
        "parameters": {
            "N": args.N,
            "r": args.r,
            "p": args.p,
            "dkLen": args.dkLen,
            "salt": args.salt,
            "dataset_file": args.dataset
        },
        "metrics": {
            "total_passwords": total_passwords,
            "matches": matches,
            "mismatches": total_passwords - matches,
            "accuracy_percent": round(accuracy, 4),
            "wall_clock_time_sec": round(wall_clock_time, 4),
            "avg_manual_ms": round(avg_manual_ms, 4),
            "avg_inbuilt_ms": round(avg_inbuilt_ms, 4),
            "manual_throughput_hps": round(manual_hps, 2),
            "inbuilt_throughput_hps": round(inbuilt_hps, 2)
        },
        "results": results
    }

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(run_output, f, indent=2)

    print(f"\n[REPLACED] Fresh results saved to '{args.output}'")
    print("Execution completed successfully!")


if __name__ == '__main__':
    main()
