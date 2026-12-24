# M153: Smarter `select_sandbox("auto")` Usability Probe

## Goal
In `src/fuzzer_llm/verification/sandbox.py`, fix `select_sandbox("auto")` so it does NOT pick `incus` / `docker` / `podman` blindly when the binary exists on `PATH` without a usable container runtime/image (which caused `fuzzerllm verify` to fail on a host with `bwrap` working out of the box!).
- Add a fast bounded helper `_is_backend_usable(tier: str) -> bool` (Wait: `bwrap` works whenever `shutil.which("bwrap")` exists; for `incus`/`docker`/`podman`, check if a container image/daemon is actually ready via lightweight check like `docker info` / `podman info` / `incus image list` OR prefer `bwrap` whenever `FUZZER_LLM_CONTAINER_IMAGE` isn't configured!).
- Specifically: `incus`/`docker`/`podman` in `build_container_cmd` require a usable container image; when `select_sandbox("auto")` runs and `bwrap` is installed, prefer `bwrap` unless a container daemon/image is actually ready (keep explicit `--sandbox incus|docker|podman` honoring the user's choice!).
- **Strict Ruff `E,F,I,UP,B,SIM`.**
