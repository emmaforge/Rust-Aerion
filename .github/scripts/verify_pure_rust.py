#!/usr/bin/env python3
"""audit19 L15: Aerion-side pure-Rust guard.

NodeRS scripts/verify-pure-rust.sh only scans the NodeRS tree;
the shipped binary embeds this library, so an external-core
spawn/download/embedding here would pass every release leg.
Config-shape names (SingBoxOutbound etc.) are legitimate and
not banned; embedding or spawning the core is. Test files may
spawn peer binaries for interop and are exempt from the spawn
rule only.
"""

import pathlib
import re
import sys
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[2]
BANNED = ["sing-box_mod", "sing_box"]
# audit20 L10: production code spawns nothing today, so ANY
# Command::new outside tests fails for manual review --
# literal/variable/concat/case variants cannot slip past.
# audit22 L11: aliased/glob Command imports and libc
# system/popen/execveat are spawn forms too.
SPAWN = re.compile(
    # audit24 L07: function-pointer form (no call paren) and
    # comment-separated tokens are spawn forms too.
    r"(process\s*(?:/\*.*?\*/\s*)?::\s*(?:/\*.*?\*/\s*)?)?Command\s*(?:/\*.*?\*/\s*)?::\s*(?:/\*.*?\*/\s*)?new\b"
    r"|\binclude!\s*\("
    r"|\b(execveat|execve|posix_spawn|exec[lvp]e?|system|popen)\s*\("
    r"|\.\s*exec\s*\("
    r"|\bpre_exec\b"
    r"|process::Command\s+as\s+\w+"
    r"|use\s+(std|tokio)::process::\*"
    r"|use\s+(std|tokio)::process::\{[^}]*\bCommand\b"
    r"|type\s+\w+\s*=\s*(std::|tokio::)?process::Command\b",
    re.IGNORECASE | re.DOTALL,
)
MANIFEST_BANNED = re.compile(r"sing-box|sing_box|singbox|xray|mihomo|clash", re.IGNORECASE)
# audit22 L11: any host (mirror/CDN/fork) serving a repo
# segment named exactly like an external core. Geo rule-set
# repos (sing-geosite, dns-blocklists-sing-box) do not match.
DOWNLOAD = re.compile(
    r"(github\.com|raw\.githubusercontent\.com|api\.github\.com/repos|gitlab\.com)"
    r"/(SagerNet/sing-box|XTLS/Xray-core|MetaCubeX/mihomo|Dreamacro/clash)"
    r"|(?:https?|git)://[^\s\"']+/(sing-box|singbox|xray-core|xray|mihomo|clash)(/|[-_.?&#]|$)",
    re.IGNORECASE,
)
PATH_ATTR = re.compile(
    r'#\[(?:path\s*=\s*"([^"]+)"|cfg_attr\((?:[^()]|\([^()]*\))*path\s*=\s*"([^"]+)")'
)


def decode_all(raw: bytes) -> str:
    # audit23 L11: UTF-16LE/BE text must not hide patterns
    # from a UTF-8-only scan.
    parts = [raw.decode("utf-8", errors="ignore")]
    for enc in ("utf-16-le", "utf-16-be"):
        parts.append(raw.decode(enc, errors="ignore"))
    text = "\n".join(parts)
    # Percent-encoded and string-concatenated URLs.
    for _ in range(3):
        decoded = urllib.parse.unquote(text)
        if decoded == text:
            break
        text = decoded
    text = re.sub(r"""["']\s*\+\s*["']""", "", text)
    return text



def is_test(path: pathlib.Path) -> bool:
    # audit20 L10: relative parts only -- an ancestor checkout
    # directory named tests/testdata must not exempt everything.
    try:
        parts = path.relative_to(ROOT).parts
    except ValueError:
        parts = path.parts
    return "tests" in parts or path.name == "tests.rs" or "testdata" in parts


def main() -> int:
    failures = []
    scanned = 0
    # audit20 L10: Cargo manifests are part of the surface
    # (a sing-box/xray/mihomo dependency crate must fail here,
    # not only in NodeRS's lock scan).
    manifests = [ROOT / "Cargo.toml", ROOT / "Cargo.lock"]
    manifests += sorted(ROOT.glob("crates/*/Cargo.toml"))
    # audit24 L07: build config is part of the surface
    # (a .cargo/config.toml source replacement / rustflags
    # linker wrapper must not bypass the manifest scan).
    for cfg in (ROOT / ".cargo" / "config.toml", ROOT / ".cargo" / "config"):
        if cfg.is_file():
            manifests.append(cfg)
    for manifest in manifests:
        if manifest.is_symlink():
            failures.append(f"symlinked manifest/config: {manifest.relative_to(ROOT)}")
            continue
        if not manifest.is_file():
            failures.append(f"missing {manifest.name}; cannot verify dependency surface")
            continue
        scanned += 1
        manifest_text = decode_all(manifest.read_bytes())
        # audit24 L07: renamed-fork git sources still carry
        # the core repo segment in their URL.
        if DOWNLOAD.search(manifest_text):
            failures.append(
                f"forbidden external-core source URL in {manifest.relative_to(ROOT)}"
            )
        if MANIFEST_BANNED.search(manifest_text):
            failures.append(
                f"forbidden external-core dependency in {manifest.relative_to(ROOT)}"
            )
    # audit22 L11: future workspace members under crates/.
    for base in [ROOT / "src", ROOT / "crates", ROOT / "build.rs"]:
        if not base.exists():
            continue
        paths = [base] if base.is_file() else sorted(base.rglob("*"))
        for path in paths:
            if path.is_symlink():
                failures.append(f"symlink in scan surface: {path.relative_to(ROOT)}")
                continue
            if not path.is_file():
                continue
            scanned += 1
            # Binary files are scanned as text too (audit19
            # L15: grep -I skipped them on the NodeRS side).
            text = decode_all(path.read_bytes())
            lowered = text.lower()
            # Test identifiers (sing_mux_interop_sing_box_client,
            # named exactly by the CI interop guard) are exempt
            # from the identifier ban, like the spawn rule.
            for pattern in [] if is_test(path) else BANNED:
                if pattern in lowered:
                    failures.append(
                        f"forbidden external-core pattern {pattern!r}: "
                        f"{path.relative_to(ROOT)}"
                    )
            spawn_text = re.sub(
                r'include!\s*\(\s*concat!\s*\(\s*env!\s*\(\s*"OUT_DIR"[^)]*\)[^)]*\)',
                "", text)
            if not is_test(path) and SPAWN.search(spawn_text):
                failures.append(
                    f"forbidden external-core spawn: {path.relative_to(ROOT)}"
                )
            if not is_test(path):
                # audit24 L07: tests.rs exemption is only
                # valid under #[cfg(test)]; a production
                # `mod tests;` mount makes it production code.
                for m in re.finditer(
                        r"^\s*(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+tests\s*;", text, re.M):
                    # Only attribute lines immediately above the
                    # mount count; cfg(test) in a comment/string
                    # or far above does not exempt it.
                    before_lines = text[:m.start()].rstrip().splitlines()[-3:]
                    before = "\n".join(
                        ln for ln in before_lines
                        if ln.strip().startswith("#["))
                    if "cfg(test)" not in before and "cfg_attr(test" not in before:
                        failures.append(
                            f"production mod tests mount: {path.relative_to(ROOT)}"
                        )
                for groups in PATH_ATTR.findall(text):
                    target = next(g for g in groups if g)
                    parts = pathlib.PurePosixPath(target).parts
                    if "tests" in parts or "testdata" in parts or parts[-1:] == ("tests.rs",):
                        failures.append(
                            f"production #[path] into tests/testdata: "
                            f"{path.relative_to(ROOT)} -> {target}"
                        )
            if DOWNLOAD.search(text):
                failures.append(
                    f"forbidden external-core download reference: "
                    f"{path.relative_to(ROOT)}"
                )
    # audit21 L09: scanned floor -- manifests alone (2) must
    # not pass when src/ vanished.
    if scanned < 50:
        failures.append(
            f"too few files scanned ({scanned}); cannot verify pure-Rust surface"
        )
    for failure in failures:
        print(failure, file=sys.stderr)
    if failures:
        return 1
    print(f"Aerion pure-Rust check passed ({scanned} files).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
