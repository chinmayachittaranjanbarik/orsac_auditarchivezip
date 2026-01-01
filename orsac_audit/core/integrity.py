import hashlib
from pathlib import Path
import json
from datetime import datetime, timezone

def sha256_file(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()

def generate_evidence_manifest(evidence_dir: Path) -> Path:
    """
    Generates a cryptographic manifest for all evidence files.
    """
    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "algorithm": "SHA-256",
        "files": []
    }

    for f in sorted(evidence_dir.rglob("*")):
        if f.is_file() and f.name != "evidence_manifest.json":
            manifest["files"].append({
                "file": str(f.relative_to(evidence_dir)),
                "sha256": sha256_file(f)
            })

    manifest_path = evidence_dir / "evidence_manifest.json"
    with open(manifest_path, "w", encoding="utf-8") as mf:
        json.dump(manifest, mf, indent=2)

    return manifest_path
