"""Dry-run migration planner for moving legacy V1 notes/ files into V2 notes/users/<user_id>/."""

import argparse
from pathlib import Path

import storage


def build_migration_plan(owner_id: int, entries_iter=None) -> list[dict]:
    """Return planned source -> target key mappings for legacy V1 objects without mutating storage."""
    if int(owner_id) <= 0:
        raise ValueError("owner_id must be a positive integer")

    source_entries = entries_iter if entries_iter is not None else storage.entries()
    plan = []
    for key, size in source_entries:
        if storage.pattern.fullmatch(key):
            _, department, semester, filename = key.split("/")
            target_key = f"notes/users/{int(owner_id)}/{department}/{semester}/{filename}"
            plan.append(
                {
                    "source_key": key,
                    "target_key": target_key,
                    "owner_id": int(owner_id),
                    "department": department,
                    "semester": semester,
                    "original_filename": filename[33:],
                    "extension": Path(filename[33:]).suffix.lower(),
                    "size_bytes": int(size),
                }
            )
    return plan


def main():
    parser = argparse.ArgumentParser(
        description="Preview V1 -> V2 user-isolated storage migration plan (dry-run only)."
    )
    parser.add_argument("--owner-id", type=int, required=True, help="Target User.id in SQLite.")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=True,
        help="Print migration plan without copying or deleting any objects (default).",
    )
    args = parser.parse_args()

    plan = build_migration_plan(args.owner_id)
    mode = "AWS S3" if storage.bucket else f"Local disk ({storage.root})"
    print(f"[DRY-RUN] Mode: {mode} | Legacy V1 objects matched: {len(plan)}")
    for item in plan:
        print(
            f"  PLAN COPY: {item['source_key']} -> {item['target_key']} "
            f"({item['size_bytes']} bytes, owner={item['owner_id']})"
        )
    print("No files or S3 objects were copied, modified, or deleted.")


if __name__ == "__main__":
    main()
