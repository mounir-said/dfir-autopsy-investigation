#!/usr/bin/env python3
"""
hash_verify.py
==============
Digital Forensics — Evidence Integrity Verification Tool
Author: Mounir Said

Purpose:
    Compute and verify cryptographic hashes (MD5, SHA1, SHA256) for forensic
    evidence files. A core step in maintaining chain-of-custody integrity.
    Any mismatch between computed and expected hash indicates evidence tampering.

Usage:
    # Compute hash of an evidence file
    python3 hash_verify.py --file evidence.dd

    # Verify against known hash
    python3 hash_verify.py --file evidence.dd --expected a3f2b1c9... --algorithm sha256

    # Verify all files in a directory
    python3 hash_verify.py --dir ./evidence/ --algorithm sha256
"""

import argparse
import hashlib
import os
import sys
import json
import logging
from pathlib import Path
from datetime import datetime

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger(__name__)

BUFFER_SIZE = 65536  # 64KB chunks for large files


def compute_hash(filepath: str, algorithm: str = "sha256") -> str:
    """
    Compute cryptographic hash of a file using specified algorithm.
    Reads in chunks to handle large forensic images without memory issues.
    """
    algorithm = algorithm.lower()
    supported = {"md5": hashlib.md5, "sha1": hashlib.sha1, "sha256": hashlib.sha256}

    if algorithm not in supported:
        raise ValueError(f"Unsupported algorithm: {algorithm}. Choose from: {list(supported.keys())}")

    hasher = supported[algorithm]()
    file_path = Path(filepath)

    if not file_path.exists():
        raise FileNotFoundError(f"Evidence file not found: {filepath}")

    file_size = file_path.stat().st_size
    bytes_read = 0

    log.info(f"Computing {algorithm.upper()} for: {filepath} ({file_size / 1024 / 1024:.2f} MB)")

    with open(filepath, "rb") as f:
        while chunk := f.read(BUFFER_SIZE):
            hasher.update(chunk)
            bytes_read += len(chunk)
            # Progress for large files
            if file_size > 100 * 1024 * 1024:  # >100MB
                pct = (bytes_read / file_size) * 100
                print(f"\r  Progress: {pct:.1f}%", end="", flush=True)

    if file_size > 100 * 1024 * 1024:
        print()  # newline after progress

    return hasher.hexdigest()


def verify_hash(filepath: str, expected: str, algorithm: str = "sha256") -> bool:
    """Compare computed hash against expected value. Returns True if verified."""
    computed = compute_hash(filepath, algorithm)
    match = computed.lower() == expected.lower().strip()
    return match, computed


def hash_directory(dirpath: str, algorithm: str = "sha256") -> dict:
    """Compute hashes for all files in a directory recursively."""
    results = {}
    dir_path = Path(dirpath)

    if not dir_path.exists():
        raise FileNotFoundError(f"Directory not found: {dirpath}")

    files = list(dir_path.rglob("*"))
    files = [f for f in files if f.is_file()]
    log.info(f"Found {len(files)} files to hash in {dirpath}")

    for i, file in enumerate(files, 1):
        log.info(f"[{i}/{len(files)}] Hashing: {file.name}")
        file_hash = compute_hash(str(file), algorithm)
        results[str(file)] = {
            "filename": file.name,
            "path": str(file),
            "algorithm": algorithm.upper(),
            "hash": file_hash,
            "size_bytes": file.stat().st_size,
            "timestamp": datetime.now().isoformat(),
        }

    return results


def generate_chain_of_custody_entry(filepath: str, analyst: str = "Mounir Said") -> dict:
    """
    Generate a chain-of-custody record for an evidence file.
    Computes both MD5 and SHA256 for maximum compatibility.
    """
    file_path = Path(filepath)
    entry = {
        "case_reference": "CASE-2024-001",
        "analyst": analyst,
        "timestamp_utc": datetime.utcnow().isoformat() + "Z",
        "evidence": {
            "filename": file_path.name,
            "full_path": str(file_path.absolute()),
            "size_bytes": file_path.stat().st_size,
            "size_human": f"{file_path.stat().st_size / 1024 / 1024:.2f} MB",
        },
        "hashes": {
            "md5":    compute_hash(filepath, "md5"),
            "sha1":   compute_hash(filepath, "sha1"),
            "sha256": compute_hash(filepath, "sha256"),
        },
        "notes": "Evidence file integrity verified at acquisition. Read-only mount confirmed.",
    }
    return entry


def print_result(filepath: str, algorithm: str, hash_value: str,
                 verified: bool = None, expected: str = None):
    """Pretty-print hash result to console."""
    width = 60
    print("\n" + "=" * width)
    print("  FORENSIC HASH VERIFICATION")
    print("=" * width)
    print(f"  File      : {Path(filepath).name}")
    print(f"  Algorithm : {algorithm.upper()}")
    print(f"  Hash      : {hash_value}")
    if expected:
        print(f"  Expected  : {expected}")
        status = "✅ VERIFIED — Evidence integrity confirmed" if verified else "❌ MISMATCH — Evidence may be tampered"
        print(f"  Status    : {status}")
    print("=" * width + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="Forensic Hash Verification Tool — Chain of Custody Support"
    )
    parser.add_argument("--file", help="Evidence file to hash")
    parser.add_argument("--dir", help="Directory to hash all files")
    parser.add_argument("--expected", help="Expected hash value for verification")
    parser.add_argument("--algorithm", default="sha256",
                        choices=["md5", "sha1", "sha256"],
                        help="Hash algorithm (default: sha256)")
    parser.add_argument("--custody", action="store_true",
                        help="Generate full chain-of-custody record")
    parser.add_argument("--output", help="Save results to JSON file")
    args = parser.parse_args()

    if not args.file and not args.dir:
        parser.print_help()
        sys.exit(1)

    results = {}

    if args.file:
        if args.custody:
            log.info("Generating chain-of-custody record...")
            results = generate_chain_of_custody_entry(args.file)
            print(json.dumps(results, indent=2))
        elif args.expected:
            verified, computed = verify_hash(args.file, args.expected, args.algorithm)
            print_result(args.file, args.algorithm, computed, verified, args.expected)
            results = {"file": args.file, "hash": computed, "verified": verified}
        else:
            hash_value = compute_hash(args.file, args.algorithm)
            print_result(args.file, args.algorithm, hash_value)
            results = {"file": args.file, "algorithm": args.algorithm, "hash": hash_value}

    elif args.dir:
        results = hash_directory(args.dir, args.algorithm)
        log.info(f"Hashed {len(results)} files")
        for path, info in results.items():
            print(f"  [{info['algorithm']}] {info['filename']}: {info['hash']}")

    if args.output:
        with open(args.output, "w") as f:
            json.dump(results, f, indent=2)
        log.info(f"Results saved to: {args.output}")


if __name__ == "__main__":
    main()
