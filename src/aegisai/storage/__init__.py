"""Local assessment persistence and artifact path validation."""

import ctypes
import json
import os
import re
import stat
import tempfile
from pathlib import Path

from aegisai.core.errors import AegisError
from aegisai.core.models import RunRecord

_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}\Z")


def is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        return bool(getattr(path.lstat(), "st_file_attributes", 0) & 0x400)
    except FileNotFoundError:
        return False


def run_path(output_dir: Path, run_id: str) -> Path:
    if not _RUN_ID.fullmatch(run_id) or run_id in {".", ".."}:
        raise AegisError("Invalid run ID.")
    root = Path(os.path.abspath(output_dir))
    if os.name == "nt":
        if root.anchor.startswith("\\\\"):
            raise AegisError("Artifact root must be on a local drive.")
        if ctypes.windll.kernel32.GetDriveTypeW(str(root.anchor)) == 4:
            raise AegisError("Artifact root must be on a local drive.")
    if any(is_link_or_junction(parent) for parent in (root, *root.parents)):
        raise AegisError(
            "Artifact root and its parent directories cannot be links or junctions."
        )
    path = output_dir / run_id
    if is_link_or_junction(path):
        raise AegisError("Run directory cannot be a symbolic link.")
    return path


def atomic_write(path: Path, content: str) -> None:
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="", dir=path.parent, delete=False
        ) as file:
            temporary_path = file.name
            file.write(content)
        os.replace(temporary_path, path)
    finally:
        if temporary_path and os.path.exists(temporary_path):
            os.unlink(temporary_path)


def write_reports(record: RunRecord, output_dir: Path, formats: set[str]) -> Path:
    from aegisai.reporting import generate_reports

    directory = run_path(output_dir, record.run_id)
    try:
        output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        directory.mkdir(mode=0o700, exist_ok=False)
        save_run(record, directory)
        generate_reports(record, directory, formats)
    except OSError as exc:
        raise AegisError(f"Could not write assessment results: {exc}") from exc
    return directory


def save_run(record: RunRecord, directory: Path) -> None:
    atomic_write(
        directory / "run.json",
        json.dumps(record.to_dict(), indent=2, ensure_ascii=False),
    )
    atomic_write(
        directory / "results.jsonl",
        "".join(
            json.dumps(item, ensure_ascii=False) + "\n"
            for item in record.to_dict()["results"]
        ),
    )


def load_run(output_dir: Path, run_id: str) -> RunRecord:
    directory = run_path(output_dir, run_id)
    try:
        path = directory / "run.json"
        if is_link_or_junction(path):
            raise AegisError("Saved run cannot be a symbolic link or junction.")
        info = path.stat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink > 1
            or info.st_size > 50_000_000
        ):
            raise AegisError(
                "Saved run must be a regular, unlinked file of at most 50 MB."
            )
        record = RunRecord.from_dict(json.loads(path.read_text(encoding="utf-8")))
        if record.run_id != run_id:
            raise AegisError("Saved run ID does not match its directory.")
        return record
    except OSError as exc:
        raise AegisError(f"Cannot load saved assessment {run_id}: {exc}") from exc
    except (UnicodeDecodeError, TypeError, KeyError, ValueError):
        raise AegisError(
            f"Cannot load saved assessment {run_id}: invalid or malformed data."
        ) from None
