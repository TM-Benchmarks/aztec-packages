#!/usr/bin/env python3
"""Flatten variant binaries into /targets/ and generate a unified v2 manifest.

Replaces the Dockerfile shell loop and merge_fuzzer_manifests_v2.py with a
single script that owns all variant knowledge in one place.

Usage (from barretenberg/cpp/ during Docker build):
    python3 scripts/flatten_and_manifest.py /targets /tmp/fuzzer_manifest.json
"""

import json
import os
import shutil
import sys

# (build_dir, suffix, label, schedulable)
# Schedulable variants become targets in the manifest.
# Companion variants (asan, cov) are copied to /targets/ but NOT listed —
# the entrypoint discovers them by suffix convention.
VARIANTS = [
    ("bin-fuzzing",           "",       "asm",   True),
    ("bin-fuzzing-noasm",     "_noasm", "noasm", True),
    ("bin-fuzzing-asan",      "_asan",  "asan",  False),
    ("build-fuzzing-cov/bin", "_cov",   "cov",   False),
    ("bin-fuzzing-avm",       "_avm",   "avm",   True),
]


def _copy_executables(src_dir: str, dest_dir: str, suffix: str) -> list[str]:
    """Copy executable files from src_dir to dest_dir/<name><suffix>. Returns names copied."""
    copied = []
    if not os.path.isdir(src_dir):
        return copied
    for name in sorted(os.listdir(src_dir)):
        src = os.path.join(src_dir, name)
        if os.path.isfile(src) and os.access(src, os.X_OK):
            shutil.copy2(src, os.path.join(dest_dir, f"{name}{suffix}"))
            copied.append(name)
    return copied


def _load_preset_manifest(build_dir: str) -> dict[str, str]:
    """Read per-preset manifest and return {fuzzer_name: source_path}."""
    # Per-preset manifests live at <build_dir>/fuzzer_manifest.json (or in bin/)
    for candidate in [
        os.path.join(build_dir, "fuzzer_manifest.json"),
        os.path.join(os.path.dirname(build_dir), "fuzzer_manifest.json"),
    ]:
        if os.path.exists(candidate):
            with open(candidate) as f:
                data = json.load(f)
            return {fz["name"]: fz["source_path"] for fz in data.get("fuzzers", [])}
    return {}


def main():
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <targets_dir> <manifest_output> [--cpus N] [--memory-gb N]")
        sys.exit(1)

    targets_dir = sys.argv[1]
    manifest_out = sys.argv[2]

    cpus = 4
    memory_gb = 8
    for i, arg in enumerate(sys.argv[3:], 3):
        if arg == "--cpus" and i + 1 < len(sys.argv):
            cpus = int(sys.argv[i + 1])
        if arg == "--memory-gb" and i + 1 < len(sys.argv):
            memory_gb = int(sys.argv[i + 1])

    os.makedirs(targets_dir, exist_ok=True)

    # Coverage names (for adding "coverage" to modes)
    cov_dir = next((d for d, s, _, _ in VARIANTS if s == "_cov"), None)
    cov_names = set(_load_preset_manifest(cov_dir).keys()) if cov_dir else set()

    targets = []
    total_copied = 0

    for build_dir, suffix, label, schedulable in VARIANTS:
        copied = _copy_executables(build_dir, targets_dir, suffix)
        total_copied += len(copied)

        if not schedulable:
            continue

        meta = _load_preset_manifest(build_dir)
        for name in copied:
            source_path = meta.get(name, "")
            modes = ["fuzz", "minimize", "reproduce", "regress"]
            if name in cov_names:
                modes.append("coverage")

            targets.append({
                "name": f"{name}{suffix}",
                "display_name": f"{name} ({label})",
                "language": "c++",
                "fuzzer_engine": "libfuzzer",
                "source_path": f"barretenberg/cpp/src/barretenberg/{source_path}" if source_path else "",
                "modes": modes,
                "resources": {"cpus": cpus, "memory_gb": memory_gb},
            })

    manifest = {"schema": "2", "targets": targets}
    os.makedirs(os.path.dirname(manifest_out) or ".", exist_ok=True)
    with open(manifest_out, "w") as f:
        json.dump(manifest, f, indent=2)

    print(f"Copied {total_copied} binaries to {targets_dir}, "
          f"wrote {len(targets)} targets to {manifest_out}")


if __name__ == "__main__":
    main()
