"""M268 3-Way Backend <-> Frontend <-> OpenAPI Parity Gate."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
ARENA_DIR = REPO_ROOT / "arena"
ROUTE_FILES = (
    ARENA_DIR / "crates" / "arena-server" / "src" / "routes.rs",
    ARENA_DIR / "crates" / "arena-server" / "src" / "queue_routes.rs",
    ARENA_DIR / "crates" / "arena-server" / "src" / "providers_routes.rs",
    ARENA_DIR / "crates" / "arena-server" / "src" / "diagnostics_routes.rs",
    ARENA_DIR / "crates" / "arena-server" / "src" / "v3_routes.rs",
    ARENA_DIR / "crates" / "arena-server" / "src" / "studio_routes.rs",
)
OPENAPI_YAML = ARENA_DIR / "openapi.yaml"
API_TS = ARENA_DIR / "web" / "src" / "lib" / "api.ts"
API_V3_TS = ARENA_DIR / "web" / "src" / "lib" / "apiV3.ts"
STUDIO_API_TS = ARENA_DIR / "web" / "src" / "lib" / "studioApi.ts"
WEB_SRC = ARENA_DIR / "web" / "src"
CRATES_DIR = ARENA_DIR / "crates"


def _extract_rust_routes() -> set[str]:
    """Extract every `.route("...", ...)` path across all arena-server routers."""
    found: set[str] = set()
    for route_file in ROUTE_FILES:
        if route_file.exists():
            text = route_file.read_text(encoding="utf-8")
            found.update(re.findall(r'\.route\(\s*"([^"]+)"', text))
    return found


def _load_openapi_paths() -> dict[str, dict]:
    """Load openapi.yaml and return the paths mapping."""
    with OPENAPI_YAML.open(encoding="utf-8") as f:
        spec = yaml.safe_load(f)
    return spec["paths"]


def _normalize_param_names(path: str) -> str:
    """Normalize {param_name} segments to {param} for comparison."""
    return re.sub(r"\{[^}]+\}", "{param}", path)


def _compile_rust_route_regex(route: str) -> re.Pattern[str]:
    """Compile a Rust route path into a regex where {param} becomes [^/]+."""
    parts = route.split("/")
    regex_parts = []
    for part in parts:
        if part.startswith("{") and part.endswith("}"):
            regex_parts.append(r"[^/]+")
        else:
            regex_parts.append(re.escape(part))
    return re.compile("^" + "/".join(regex_parts) + "$")


def _extract_frontend_api_calls() -> set[str]:
    """Extract REST endpoint patterns from api.ts, apiV3.ts, and studioApi.ts."""
    text = API_TS.read_text(encoding="utf-8")
    if API_V3_TS.exists():
        text += "\n" + API_V3_TS.read_text(encoding="utf-8")
    if STUDIO_API_TS.exists():
        text += "\n" + STUDIO_API_TS.read_text(encoding="utf-8")
    raw_paths: list[str] = []

    for m in re.finditer(r"`([^`]*API_BASE[^`]*)`", text):
        raw_paths.append(m.group(1))
    for m in re.finditer(r'rerequest(?:V3)?(?:<[^>]+>)?\(\s*"([^"]+)"', text):
        raw_paths.append(m.group(1))
    for m in re.finditer(r"request(?:V3)?(?:<[^>]+>)?\(\s*'([^']+)'", text):
        raw_paths.append(m.group(1))
    for m in re.finditer(r"request(?:V3)?(?:<[^>]+>)?\(\s*`([^`]+)`", text):
        raw_paths.append(m.group(1))

    normalized: set[str] = set()
    for raw in raw_paths:
        if raw == "${API_BASE}${path}":
            continue
        path = re.sub(r"\$\{API_BASE\}", "", raw)
        path = re.sub(r"\$\{[^}]*\?\s*[^}]*$", "", path)
        path = re.sub(r"\$\{query[^}]*\}?$", "", path)
        path = path.split("?")[0]
        path = re.sub(r"\$\{[^}]+\}", "{param}", path)
        if not path.startswith("/api/v1"):
            path = "/api/v1" + (path if path.startswith("/") else "/" + path)
        if path in ("/api/v1/{param}", "/api/v1{param}"):
            continue
        # Skip entries that contain newlines or semicolons (extraction artifacts)
        if "\n" in path or ";" in path:
            continue
        if path:
            normalized.add(path)
    return normalized


def test_openapi_yaml_valid_and_covers_every_rust_route() -> None:
    """Every Rust route is in OpenAPI and every OpenAPI path is in routes.rs."""
    with OPENAPI_YAML.open(encoding="utf-8") as f:
        spec = yaml.safe_load(f)

    assert spec["openapi"].startswith("3.1"), f"Expected OpenAPI 3.1.x, got {spec['openapi']}"

    security_schemes = spec.get("components", {}).get("securitySchemes", {})
    assert "bearerAuth" in security_schemes, "bearerAuth security scheme missing from OpenAPI spec"

    rust_routes = _extract_rust_routes()
    openapi_paths = _load_openapi_paths()

    # Normalize both sides for comparison
    rust_normalized = {_normalize_param_names(r) for r in rust_routes}
    openapi_normalized = {_normalize_param_names(p) for p in openapi_paths}

    # Every Rust route must be documented in OpenAPI
    undocumented = rust_normalized - openapi_normalized
    assert not undocumented, f"Rust routes missing from OpenAPI spec: {undocumented}"

    # Every OpenAPI path must exist in routes.rs (no phantom/stale docs)
    phantom = openapi_normalized - rust_normalized
    assert not phantom, f"OpenAPI paths not found in routes.rs: {phantom}"


def test_frontend_api_client_calls_match_real_rust_routes() -> None:
    """Every frontend API call matches a registered Rust route (normalized)."""
    rust_routes = _extract_rust_routes()
    rust_regexes = [_compile_rust_route_regex(r) for r in rust_routes]

    frontend_calls = _extract_frontend_api_calls()

    # Ensure the regex actually captured a meaningful number of calls
    assert len(frontend_calls) >= 20, (
        f"Expected at least 20 frontend API calls, got {len(frontend_calls)}: {sorted(frontend_calls)}"
    )

    unmatched: list[str] = []
    for call in frontend_calls:
        # Skip the generic request() wrapper's own `${API_BASE}${path}` line
        if call in ("/api/v1/{param}", "/api/v1{param}"):
            continue
        matched = any(rx.match(call) for rx in rust_regexes)
        if not matched:
            unmatched.append(call)

    assert not unmatched, f"Frontend API calls with no matching Rust route: {unmatched}"


def test_zero_unsafe_and_zero_dangerously_set_inner_html_invariants() -> None:
    """No unsafe_code in Rust crates; no dangerouslySetInnerHTML in web sources."""
    # Check every lib.rs / main.rs for #![forbid(unsafe_code)]
    for crate_dir in sorted(CRATES_DIR.iterdir()):
        if not crate_dir.is_dir():
            continue
        src_dir = crate_dir / "src"
        if not src_dir.is_dir():
            continue
        for entry_point in ("lib.rs", "main.rs"):
            file_path = src_dir / entry_point
            if file_path.exists():
                content = file_path.read_text(encoding="utf-8")
                assert "#![forbid(unsafe_code)]" in content, (
                    f"{file_path} is missing #![forbid(unsafe_code)]"
                )

    # Check zero .ts/.tsx files contain dangerouslySetInnerHTML
    offenders: list[str] = []
    for ext in ("*.ts", "*.tsx"):
        for ts_file in WEB_SRC.rglob(ext):
            content = ts_file.read_text(encoding="utf-8")
            if "dangerouslySetInnerHTML" in content:
                offenders.append(str(ts_file))
    assert not offenders, f"Files containing dangerouslySetInnerHTML: {offenders}"