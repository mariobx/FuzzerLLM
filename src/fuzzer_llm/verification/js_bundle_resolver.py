from __future__ import annotations

import posixpath
import re


def rewrite_relative_requires(js_source: str, *, src_mount: str = "/src") -> str:
    """
    Rewrite relative require('./x') and require('../x') to absolute '/src/...' paths.

    This ensures that Node.js harnesses running in isolated environments (like bwrap)
    can resolve internal module dependencies that use relative paths.

    Args:
        js_source: The original JavaScript source code.
        src_mount: The absolute path where the source code is mounted in the sandbox.

    Returns:
        The JavaScript source code with relative requires rewritten to absolute paths.
    """
    # Pattern matches: require( ' or " followed by ./ or ../ and non-quote chars, then closing quote and )
    # Group 1: The quote character (' or ")
    # Group 2: The relative path (./... or ../...)
    pattern = re.compile(r"require\(\s*(['\"])(\.\.?/[^'\"]+)\1\s*\)")

    def replace_match(match: re.Match[str]) -> str:
        quote = match.group(1)
        rel_path = match.group(2)

        # Normalize the path relative to the src_mount.
        # We use posixpath to ensure consistent behavior regardless of host OS.
        # We strip the leading './' if present to allow posixpath.join to work correctly.
        if rel_path.startswith("./"):
            clean_rel = rel_path[2:]
        else:
            clean_rel = rel_path

        # Join with src_mount and normalize (handles ../)
        absolute_path = posixpath.normpath(posixpath.join(src_mount, clean_rel))

        # Security/Safety check: Ensure the resolved path is still within src_mount.
        # This prevents require('../../../etc/passwd') style escapes.
        base = src_mount.rstrip("/")
        if absolute_path != base and not absolute_path.startswith(base + "/"):
            return match.group(0)

        return f"require({quote}{absolute_path}{quote})"

    return pattern.sub(replace_match, js_source)
