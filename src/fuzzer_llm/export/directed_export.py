from __future__ import annotations

import json
from pathlib import Path

__all__ = ["render_aflgo_distances", "write_directed_bundle"]


def render_aflgo_distances(distances: dict[str, int]) -> str:
    items = sorted(distances.items(), key=lambda kv: (kv[1], kv[0]))
    if not items:
        return ""
    lines = [f"{node_id},{float(dist):.2f}" for node_id, dist in items]
    return "\n".join(lines) + "\n"


def write_directed_bundle(distances: dict[str, int], out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)

    cfg_path = out_dir / "distance.cfg.txt"
    cfg_path.write_text(render_aflgo_distances(distances))

    sorted_items = sorted(distances.items(), key=lambda kv: (kv[1], kv[0]))
    json_path = out_dir / "libafl_targets.json"
    payload = {
        "format": "libafl-directed-v1",
        "targets": [{"id": k, "distance": v} for k, v in sorted_items],
    }
    json_path.write_text(json.dumps(payload, indent=2) + "\n")

    return cfg_path, json_path
