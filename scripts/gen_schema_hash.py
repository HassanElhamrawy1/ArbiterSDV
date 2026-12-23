#!/usr/bin/env python3
"""Generate or verify contracts/schema_hash.lock across contract files."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


# Find the repo root containing both contracts/ and scripts/.
def find_repo_root(start_path: Path) -> Path:
    current = start_path.resolve()
    for candidate in [current, *current.parents]:
        if (candidate / "contracts").is_dir() and (candidate / "scripts").is_dir():
            return candidate
    return current


# Normalize CRLF/CR to LF (Line Feed) so hashes stay identical across OS (Operating System)es.
def normalize_bytes_for_hash(raw_bytes: bytes) -> bytes:
    return raw_bytes.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


# Collect *.arxml and arbiter.proto in sorted order, deduplicated by resolved path.
def collect_contract_files(repo_root: Path) -> list[Path]:
    contract_files: list[Path] = []

    arxml_dir = repo_root / "contracts" / "arxml"
    if arxml_dir.is_dir():
        contract_files.extend(sorted(arxml_dir.rglob("*.arxml")))

    proto_file = repo_root / "contracts" / "proto" / "arbiter.proto"
    if proto_file.is_file():
        contract_files.append(proto_file)

    unique_files: list[Path] = []
    seen: set[Path] = set()
    for path in contract_files:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique_files.append(resolved)

    return unique_files


# Compute per-file SHA-256 (Secure Hash Algorithm 256-bit) hashes plus one combined hash bound to relative paths.
def compute_schema_hash(repo_root: Path, files: list[Path]) -> tuple[str, list[dict[str, str]]]:
    master_hasher = hashlib.sha256()
    file_entries: list[dict[str, str]] = []

    for file_path in files:
        rel_posix = file_path.relative_to(repo_root).as_posix()
        normalized_content = normalize_bytes_for_hash(file_path.read_bytes())
        per_file_hash = hashlib.sha256(normalized_content).hexdigest()

        master_hasher.update(rel_posix.encode("utf-8"))
        master_hasher.update(b"\x00")
        master_hasher.update(normalized_content)
        master_hasher.update(b"\n---FILE-BOUNDARY---\n")

        file_entries.append({"path": rel_posix, "sha256": per_file_hash})

    return master_hasher.hexdigest(), file_entries


# Build the JSON (JavaScript Object Notation) manifest written to schema_hash.lock.
def build_lock_payload(schema_hash: str, file_entries: list[dict[str, str]]) -> dict[str, object]:
    return {
        "schema_lock_version": "1.0.0",
        "algorithm": "sha256",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "schema_hash": schema_hash,
        "contract_files": file_entries,
    }


# Parse CLI (Command-Line Interface) flags for output path, drift checking, and quiet mode.
def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate or verify contracts/schema_hash.lock for ArbiterSDV."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("contracts/schema_hash.lock"),
        help="Output lock file path relative to repo root.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail with exit code 1 if lock file is missing, invalid, or drifted.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Print only the SHA-256 (Secure Hash Algorithm 256-bit) digest on success.",
    )
    return parser.parse_args(argv)


# Verify drift in --check mode, or regenerate and write the lock file.
def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    repo_root = find_repo_root(Path(__file__).parent)
    lock_path = (
        (repo_root / args.output).resolve()
        if not args.output.is_absolute()
        else args.output
    )

    contract_files = collect_contract_files(repo_root)
    if not contract_files:
        print(
            "ERROR: No contract files found under contracts/arxml/*.arxml or contracts/proto/arbiter.proto.",
            file=sys.stderr,
        )
        return 2

    computed_hash, file_entries = compute_schema_hash(repo_root, contract_files)

    if args.check:
        if not lock_path.is_file():
            print(f"ERROR: Lock file missing: {lock_path}", file=sys.stderr)
            return 1

        try:
            existing = json.loads(lock_path.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"ERROR: Failed to parse lock file ({lock_path}): {exc}", file=sys.stderr)
            return 1

        existing_hash = existing.get("schema_hash", "")
        if existing_hash != computed_hash:
            print("SCHEMA DRIFT DETECTED (fail-closed):")
            print(f"  Locked hash  : {existing_hash}")
            print(f"  Computed hash: {computed_hash}")
            return 1

        if args.quiet:
            print(computed_hash)
        else:
            print(f"OK: schema_hash matches ({computed_hash})")
        return 0

    lock_path.parent.mkdir(parents=True, exist_ok=True)
    payload = build_lock_payload(computed_hash, file_entries)
    lock_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    if args.quiet:
        print(computed_hash)
    else:
        print(f"Wrote {lock_path.relative_to(repo_root).as_posix()}")
        print(f"Files hashed : {len(file_entries)}")
        print(f"schema_hash  : {computed_hash}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())