import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

OssFuzzLanguage = Literal["python", "c", "cpp", "rust", "go", "js", "ts", "kotlin", "swift"]


@dataclass(frozen=True)
class OssFuzzProjectSpec:
    project_name: str
    language: OssFuzzLanguage
    repo_url: str
    primary_contact: str = "security@example.com"
    sanitizers: tuple[str, ...] = ("address", "undefined")
    fuzzing_engines: tuple[str, ...] = ("libfuzzer",)
    harness_files: tuple[str, ...] = ()
    extra_apt_packages: tuple[str, ...] = ()


@dataclass(frozen=True)
class OssFuzzProjectPack:
    project_name: str
    language: OssFuzzLanguage
    base_image: str
    dockerfile: str
    build_sh: str
    project_yaml: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_name": self.project_name,
            "language": self.language,
            "base_image": self.base_image,
            "dockerfile": self.dockerfile,
            "build_sh": self.build_sh,
            "project_yaml": self.project_yaml,
        }

    def write(self, out_dir: Path) -> dict[str, Path]:
        out_dir.mkdir(parents=True, exist_ok=True)
        files = {
            "Dockerfile": self.dockerfile,
            "build.sh": self.build_sh,
            "project.yaml": self.project_yaml,
        }
        paths = {}
        for name, content in files.items():
            p = out_dir / name
            p.write_text(content, encoding="utf-8")
            if name == "build.sh":
                p.chmod(0o755)
            paths[name] = p
        return paths


def list_oss_fuzz_base_images() -> dict[str, str]:
    return {
        "c": "gcr.io/oss-fuzz-base/base-builder",
        "cpp": "gcr.io/oss-fuzz-base/base-builder",
        "python": "gcr.io/oss-fuzz-base/base-builder-python",
        "rust": "gcr.io/oss-fuzz-base/base-builder-rust",
        "go": "gcr.io/oss-fuzz-base/base-builder-go",
        "js": "gcr.io/oss-fuzz-base/base-builder-javascript",
        "ts": "gcr.io/oss-fuzz-base/base-builder-javascript",
        "kotlin": "gcr.io/oss-fuzz-base/base-builder-jvm",
        "swift": "gcr.io/oss-fuzz-base/base-builder-swift",
    }


def _validate_spec(spec: OssFuzzProjectSpec) -> None:
    if not re.match(r"^[a-z0-9][a-z0-9._-]{0,63}$", spec.project_name):
        raise ValueError(f"Invalid project_name: {spec.project_name}")
    if not spec.repo_url.startswith("https://") or any(c in spec.repo_url for c in " \t\n\r\"'`$;|&<>"):
        raise ValueError(f"Invalid repo_url: {spec.repo_url}")
    if not re.match(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", spec.primary_contact):
        raise ValueError(f"Invalid primary_contact: {spec.primary_contact}")
    for pkg in spec.extra_apt_packages:
        if not re.match(r"^[a-z0-9][a-z0-9+.-]{0,63}$", pkg):
            raise ValueError(f"Invalid apt package: {pkg}")
    for h in spec.harness_files:
        if ".." in h or h.startswith("/") or any(c in h for c in " ;|&<>"):
            raise ValueError(f"Invalid harness path: {h}")


def synthesize_oss_fuzz_pack(spec: OssFuzzProjectSpec) -> OssFuzzProjectPack:
    _validate_spec(spec)
    base_images = list_oss_fuzz_base_images()
    base_img = base_images[spec.language]

    cmd_map = {
        "c": "$CC $CFLAGS $LIB_FUZZING_ENGINE -o fuzzer harness.c",
        "cpp": "$CXX $CXXFLAGS $LIB_FUZZING_ENGINE -o fuzzer harness.cpp",
        "python": "compile_python_fuzzer",
        "rust": "cargo fuzz build",
        "go": "compile_native_go_fuzzer",
        "js": "compile_javascript_fuzzer",
        "ts": "compile_javascript_fuzzer",
        "kotlin": "javac harness.java && java -jar jazzer.jar harness",
        "swift": "swiftc -O -target x86_64-unknown-linux-gnu harness.swift -o fuzzer",
    }
    build_cmd = cmd_map.get(spec.language, "echo 'unknown language'")

    dockerfile = f"FROM {base_img}\nRUN apt-get update && apt-get install -y {' '.join(spec.extra_apt_packages)}\n"
    dockerfile += "COPY . /workdir\nWORKDIR /workdir\n"

    build_sh = f"#!/bin/bash -eu\nset -o pipefail\n{build_cmd}\n"

    yaml_lang_map = {
        "c": "c", "cpp": "c++", "python": "python", "rust": "rust",
        "go": "go", "js": "javascript", "ts": "javascript",
        "kotlin": "jvm", "swift": "swift"
    }

    allowed_sanitizers = ["address", "undefined"] if spec.language in ("c", "cpp", "rust") else []
    sanitizers_list = [s for s in spec.sanitizers if s in allowed_sanitizers]
    sanitizer_str = f"sanitizers: {sanitizers_list}" if sanitizers_list else ""

    project_yaml = (
        f"homepage: {spec.repo_url}\n"
        f"main_repo: {spec.repo_url}\n"
        f"primary_contact: {spec.primary_contact}\n"
        f"language: {yaml_lang_map[spec.language]}\n"
        f"fuzzing_engines: {list(spec.fuzzing_engines)}\n"
        f"{sanitizer_str}".strip()
    )

    return OssFuzzProjectPack(
        project_name=spec.project_name,
        language=spec.language,
        base_image=base_img,
        dockerfile=dockerfile,
        build_sh=build_sh,
        project_yaml=project_yaml,
    )


__all__ = [
    "OssFuzzLanguage",
    "OssFuzzProjectSpec",
    "OssFuzzProjectPack",
    "list_oss_fuzz_base_images",
    "synthesize_oss_fuzz_pack",
]
