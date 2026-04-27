#!/usr/bin/env python3
"""
timeline_builder.py
===================
Digital Forensics — Forensic Timeline Builder
Author: Mounir Said

Purpose:
    Build a chronological forensic timeline from file system metadata.
    Supports MACB timestamps (Modified, Accessed, Changed, Born/Created).
    Output is a CSV suitable for import into timeline analysis tools.

Usage:
    python3 timeline_builder.py --source /mnt/forensics/ --output timeline.csv
    python3 timeline_builder.py --source /mnt/forensics/ --format json --filter-ext .pdf .docx
"""

import argparse
import csv
import json
import os
import stat
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional


SUSPICIOUS_EXTENSIONS = {
    ".exe", ".bat", ".ps1", ".vbs", ".js", ".scr",
    ".dll", ".com", ".pif", ".cmd", ".msi", ".reg"
}

DOCUMENT_EXTENSIONS = {
    ".pdf", ".docx", ".doc", ".xlsx", ".xls",
    ".pptx", ".txt", ".csv", ".eml", ".msg"
}


def get_macb_timestamps(filepath: Path) -> dict:
    """
    Extract MACB timestamps from a file.
    M = Modified, A = Accessed, C = Changed (metadata), B = Born (created)
    """
    try:
        st = os.stat(filepath)
        return {
            "modified":  datetime.fromtimestamp(st.st_mtime).isoformat(),
            "accessed":  datetime.fromtimestamp(st.st_atime).isoformat(),
            "changed":   datetime.fromtimestamp(st.st_ctime).isoformat(),
            "size_bytes": st.st_size,
            "permissions": oct(stat.S_IMODE(st.st_mode)),
        }
    except (OSError, PermissionError) as e:
        return {"error": str(e)}


def classify_file(filepath: Path) -> str:
    """Classify file by extension into forensic categories."""
    ext = filepath.suffix.lower()
    if ext in SUSPICIOUS_EXTENSIONS:
        return "SUSPICIOUS_EXECUTABLE"
    elif ext in DOCUMENT_EXTENSIONS:
        return "DOCUMENT"
    elif ext in {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tiff"}:
        return "IMAGE"
    elif ext in {".mp4", ".avi", ".mkv", ".mov"}:
        return "VIDEO"
    elif ext in {".zip", ".rar", ".7z", ".tar", ".gz"}:
        return "ARCHIVE"
    elif ext in {".log", ".evtx", ".evt"}:
        return "LOG_FILE"
    else:
        return "OTHER"


def build_timeline(
    source_path: str,
    filter_extensions: Optional[list] = None,
    min_size: int = 0
) -> list:
    """
    Walk the source path and build a forensic timeline entry for each file.
    """
    source = Path(source_path)
    if not source.exists():
        print(f"[ERROR] Source path not found: {source_path}")
        sys.exit(1)

    timeline = []
    file_count = 0
    error_count = 0

    print(f"[*] Building forensic timeline from: {source_path}")
    print(f"[*] Filter extensions: {filter_extensions or 'All files'}")

    for filepath in source.rglob("*"):
        if not filepath.is_file():
            continue

        # Apply extension filter if specified
        if filter_extensions:
            if filepath.suffix.lower() not in [e.lower() for e in filter_extensions]:
                continue

        timestamps = get_macb_timestamps(filepath)
        if "error" in timestamps:
            error_count += 1
            continue

        if timestamps["size_bytes"] < min_size:
            continue

        classification = classify_file(filepath)
        is_suspicious = classification == "SUSPICIOUS_EXECUTABLE"

        entry = {
            "modified":       timestamps["modified"],
            "accessed":       timestamps["accessed"],
            "changed":        timestamps["changed"],
            "size_bytes":     timestamps["size_bytes"],
            "filename":       filepath.name,
            "extension":      filepath.suffix.lower(),
            "full_path":      str(filepath),
            "classification": classification,
            "suspicious":     is_suspicious,
            "permissions":    timestamps["permissions"],
        }

        timeline.append(entry)
        file_count += 1

        if is_suspicious:
            print(f"  [!] SUSPICIOUS FILE: {filepath.name} — {filepath}")

    # Sort by modification time (most recent first)
    timeline.sort(key=lambda x: x["modified"], reverse=True)

    print(f"\n[✓] Timeline complete: {file_count} files processed, {error_count} errors")
    suspicious_count = sum(1 for e in timeline if e["suspicious"])
    if suspicious_count:
        print(f"[!] ALERT: {suspicious_count} suspicious executable(s) found!")

    return timeline


def export_csv(timeline: list, output_path: str):
    """Export timeline to CSV for analysis in spreadsheet tools."""
    if not timeline:
        print("[!] No entries to export.")
        return

    fieldnames = ["modified", "accessed", "changed", "filename",
                  "extension", "size_bytes", "classification",
                  "suspicious", "full_path", "permissions"]

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(timeline)

    print(f"[✓] CSV timeline exported: {output_path} ({len(timeline)} entries)")


def export_json(timeline: list, output_path: str):
    """Export timeline to JSON for programmatic analysis."""
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump({"timeline": timeline, "total_entries": len(timeline)}, f, indent=2)
    print(f"[✓] JSON timeline exported: {output_path}")


def print_summary(timeline: list):
    """Print a summary of the timeline analysis."""
    if not timeline:
        return

    categories = {}
    for entry in timeline:
        cat = entry["classification"]
        categories[cat] = categories.get(cat, 0) + 1

    print("\n" + "=" * 50)
    print("  FORENSIC TIMELINE SUMMARY")
    print("=" * 50)
    print(f"  Total artifacts : {len(timeline)}")
    print()
    for cat, count in sorted(categories.items(), key=lambda x: x[1], reverse=True):
        flag = " ⚠️ " if cat == "SUSPICIOUS_EXECUTABLE" else "    "
        print(f"  {flag}{cat:<30} {count:>4}")
    print("=" * 50)

    # Show 5 most recently modified files
    print("\n  Most Recently Modified Files:")
    for entry in timeline[:5]:
        print(f"    [{entry['modified'][:19]}] {entry['filename']}")
    print()


def main():
    parser = argparse.ArgumentParser(
        description="Forensic Timeline Builder — MACB Timestamp Analysis"
    )
    parser.add_argument("--source", required=True, help="Source path (mounted image or directory)")
    parser.add_argument("--output", default="forensic_timeline.csv", help="Output file path")
    parser.add_argument("--format", choices=["csv", "json"], default="csv")
    parser.add_argument("--filter-ext", nargs="+", help="Filter by extensions (e.g. .pdf .docx)")
    parser.add_argument("--min-size", type=int, default=0, help="Minimum file size in bytes")
    args = parser.parse_args()

    timeline = build_timeline(args.source, args.filter_ext, args.min_size)
    print_summary(timeline)

    if args.format == "csv":
        export_csv(timeline, args.output)
    else:
        export_json(timeline, args.output)


if __name__ == "__main__":
    main()
