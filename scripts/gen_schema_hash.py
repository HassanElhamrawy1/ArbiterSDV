#!/usr/bin/env python3
"""
================================================================================
File: scripts/gen_schema_hash.py
Project: ArbiterSDV (ARXML-Driven Agentic SDV Orchestrator)
Purpose:
    Build a deterministic SHA-256 lock manifest (contracts/schema_hash.lock)
    over all contract artifacts (ARXML definitions + arbiter.proto), and
    support fail-closed drift verification via --check.

V-Model / Safety Notes:
    - Keeps Python agent-plane and C++ vm-plane aligned on the same contract.
    - Deterministic ordering + LF normalization prevent false drift across OSes.
    - Including relative paths + null separators prevents boundary collisions.
================================================================================
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


def find_repo_root(start_path: Path) -> Path:
    """
    Locate the repository root by walking up from `start_path` until both
    `contracts/` and `scripts/` exist. Falls back to `start_path` if run
    inside an isolated/partial directory during early scaffolding.
    """
    current = start_path.resolve()
    for candidate in [current, *current.parents]:
        # Require both directories so a nested subfolder is not mistaken for root.
        if (candidate / "contracts").is_dir() and (candidate / "scripts").is_dir():
            return candidate
    return current


def normalize_bytes_for_hash(raw_bytes: bytes) -> bytes:
    """
    Normalize Windows (CRLF) and classic Mac (CR) line endings to Unix (LF).
    Order matters: replace CRLF before CR so CRLF does not become LF+LF.
    """
    return raw_bytes.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def collect_contract_files(repo_root: Path) -> list[Path]:
    """
    Gather every contract file in a deterministic order:
      - All *.arxml under contracts/arxml/ (recursive, sorted)
      - contracts/proto/arbiter.proto (if present)
    Deduplicates via resolved paths in case symlinks overlap.
    """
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


def compute_schema_hash(repo_root: Path, files: list[Path]) -> tuple[str, list[dict[str, str]]]:
    """
    Compute:
      1. `master_hasher` hex digest over all files (path + separator + content).
      2. `file_entries` list with per-file relative POSIX path and SHA-256.
    """
    master_hasher = hashlib.sha256()
    file_entries: list[dict[str, str]] = []

    for file_path in files:
        # Use POSIX slashes so the lock file is identical on macOS and Linux.
        rel_posix = file_path.relative_to(repo_root).as_posix()
        raw_bytes = file_path.read_bytes()
        normalized_content = normalize_bytes_for_hash(raw_bytes)

        # Per-file digest helps reviewers spot which contract changed during drift.
        per_file_hash = hashlib.sha256(normalized_content).hexdigest()

        # Bind path and bytes together so moving/renaming a file changes the hash.
        master_hasher.update(rel_posix.encode("utf-8"))
        master_hasher.update(b"\x00")
        master_hasher.update(normalized_content)
        master_hasher.update(b"\n---FILE-BOUNDARY---\n")

        file_entries.append(
            {
                "path": rel_posix,
                "sha256": per_file_hash,
            }
        )

    return master_hasher.hexdigest(), file_entries


def build_lock_payload(schema_hash: str, file_entries: list[dict[str, str]]) -> dict[str, object]:
    """Construct the JSON structure written to contracts/schema_hash.lock."""
    return {
        "schema_lock_version": "1.0.0",
        "algorithm": "sha256",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "schema_hash": schema_hash,
        "contract_files": file_entries,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    """Define CLI options for lock generation (--output) and drift checks (--check)."""
    parser = argparse.ArgumentParser(
        description="Generate or verify contracts/schema_hash.lock for ArbiterSDV."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("contracts/schema_hash.lock"),
        help="Output lock file path relative to repo root (default: contracts/schema_hash.lock).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail with exit code 1 if lock file is missing, unreadable, or drifted.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Print only the SHA-256 digest on success (useful in scripts/CI).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Execute either drift verification (--check) or lock file generation."""
    args = parse_args(sys.argv[1:] if argv is None else argv)
    repo_root = find_repo_root(Path(__file__).parent)
    lock_path = (
        (repo_root / args.output).resolve()
        if not args.output.is_absolute()
        else args.output
    )

    contract_files = collect_contract_files(repo_root)
    if not contract_files:
        # Exit 2 distinguishes missing inputs from a hash mismatch (exit 1).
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

    # Create parent directories (e.g. contracts/) if someone passes a custom --output.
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