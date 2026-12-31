"""Build and compare identical release benchmarks inside GitHub Actions."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import statistics
import subprocess
import tempfile


def check(condition, message):
    # audit21 L09: assert is stripped under python3 -O.
    if not condition:
        raise SystemExit(f"protocol performance guard: {message}")


def run_grouped(args, timeout, **kwargs):
    """audit24 L16: timeout kills the whole process group,
    not just the direct child (cargo/test grandchildren)."""
    proc = subprocess.Popen(args, start_new_session=True, **kwargs)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        proc.wait()
        raise
    return subprocess.CompletedProcess(args, proc.returncode, stdout, stderr)


def build(root, destination, target):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target))
    output = run_grouped(
        ["cargo", "test", "--locked", "--release", "--no-default-features", "--lib",
         "--no-run", "--message-format=json"],
        cwd=root, env=env, text=True, stdout=subprocess.PIPE,
        timeout=1000,
    )
    def cargo_items():
        # cargo --message-format=json can interleave non-JSON
        # lines (warnings from build scripts); skip, don't die.
        for line in output.stdout.splitlines():
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            # audit15 L-29: a bare JSON scalar/array line is
            # not a cargo message; .get would crash the script.
            if isinstance(item, dict):
                yield item

    if output.returncode:
        for item in cargo_items():
            if item.get("reason") == "compiler-message":
                message = item.get("message")
                if isinstance(message, dict):
                    print(message.get("rendered", ""), flush=True)
        output.check_returncode()
    executables = [
        item["executable"] for item in cargo_items()
        if item.get("reason") == "compiler-artifact"
        and isinstance(item.get("executable"), str) and item["executable"]
        and isinstance(item.get("profile"), dict)
        and item["profile"].get("test")
    ]
    check(len(executables) == 1, f'executables={executables}')
    shutil.copy2(executables[0], destination)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--suite", choices=["codecs", "transport", "anytls", "sudoku", "authentication"], default="codecs")
    suite = parser.parse_args().suite
    current = Path.cwd()
    baseline = current / ".performance-baseline"
    results = current / "performance-results"
    # audit16 L11: stale results from a previous run must not
    # be uploaded as this run's artifact on early failure.
    # audit17 L11: symlink/file results must not crash cleanup.
    # audit18 L16: FIFO/socket/device results too -- only a
    # real directory goes to rmtree, everything else unlinks
    # (lexists via is_symlink/exists covers dangling links).
    if results.is_dir() and not results.is_symlink():
        shutil.rmtree(results)
    elif results.is_symlink() or results.exists():
        results.unlink()
    results.mkdir(parents=True)
    # audit24 L16: symlink-swap between cleanup and mkdir
    # must not redirect result writes.
    check(not results.is_symlink()
          and results.resolve().parent == current.resolve(),
          "performance-results is not a plain child directory")
    modules = {
        "vmess": "src/vmess_body/tests.rs",
        "sudoku": "src/sudoku/tests.rs",
        "mieru": "src/mieru/crypto/tests.rs",
        "uot": "src/uot/tests.rs",
    }
    if suite == "transport":
        modules = {
            "relay": "src/relay/tests.rs",
            "websocket": "src/vless_websocket/tests.rs",
            "anytls": "src/protocol/tests.rs",
            "mieru_stream": "src/mieru/tests.rs",
        }
        # Use the same in-memory underlay for both Mieru revisions. This only
        # generalizes the old private writer's type, retaining its encoding/I/O.
        replacements = {
            "src/mieru.rs": [
                ("struct MieruStreamWriter {\n    inner: OwnedWriteHalf,",
                 "struct MieruStreamWriter<W = OwnedWriteHalf> {\n    inner: W,"),
                ("impl MieruStreamWriter {\n    fn new(\n        inner: OwnedWriteHalf,",
                 "impl<W: AsyncWrite + Unpin> MieruStreamWriter<W> {\n    fn new(\n        inner: W,"),
            ],
            "src/mieru/pattern.rs": [
                ("use tokio::io::AsyncWriteExt;\nuse tokio::net::tcp::OwnedWriteHalf;",
                 "use tokio::io::{AsyncWrite, AsyncWriteExt};"),
                ("pub(super) async fn write_with_possible_fragment(\n    writer: &mut OwnedWriteHalf,",
                 "pub(super) async fn write_with_possible_fragment<W: AsyncWrite + Unpin>(\n    writer: &mut W,"),
            ],
        }
        for path, pairs in replacements.items():
            path = baseline / path
            source = path.read_text()
            for old, new in pairs:
                check(old in source or new in source, f"Unexpected baseline API: {path}")
                source = source.replace(old, new)
            path.write_text(source)
    if suite == "anytls":
        modules = {"anytls": "src/protocol/tests.rs"}
    if suite == "sudoku":
        modules = {"sudoku_transport": "src/sudoku/tests.rs"}
    if suite == "authentication":
        modules = {"mieru_auth": "src/mieru/tests.rs"}
    test_filter = (
        "authentication_performance" if suite == "authentication" else
        "sudoku_performance" if suite == "sudoku" else
        "protocol::tests::transport_performance" if suite == "anytls" else
        "transport_performance" if suite == "transport" else "protocol_performance"
    )
    # audit24 L16: rebuild the baseline performance subtree
    # from empty -- merging left stale baseline files in the
    # comparison.
    check(not (baseline / "tests").is_symlink(),
          "baseline tests parent is a symlink")
    for _src in (current / "tests/performance").rglob("*"):
        check(not _src.is_symlink(),
              f"symlink in performance sources: {_src}")
    baseline_perf = baseline / "tests/performance"
    if baseline_perf.is_dir() and not baseline_perf.is_symlink():
        shutil.rmtree(baseline_perf)
    elif baseline_perf.is_symlink() or baseline_perf.exists():
        baseline_perf.unlink()
    shutil.copytree(current / "tests/performance", baseline_perf, symlinks=False)
    for name, path in modules.items():
        test_file = baseline / path
        check(not test_file.is_symlink(),
              f"baseline module is a symlink: {test_file}")
        # A commented-out include is not an include; strip
        # block comments and string literals too.
        uncommented = re.sub(r"/\*.*?\*/", "", test_file.read_text(), flags=re.S)
        uncommented = "\n".join(
            line for line in uncommented.splitlines()
            if not line.lstrip().startswith("//"))
        uncommented = re.sub(r'"(?:\\.|[^"\\])*"', '""', uncommented)
        # The include line itself carries the path in a string;
        # detect it before string stripping would hide it.
        raw_lines = [ln for ln in test_file.read_text().splitlines()
                     if "include!" in ln and f"tests/performance/{name}.rs" in ln
                     and not ln.lstrip().startswith("//")]
        if raw_lines:
            uncommented += f" tests/performance/{name}.rs"
        if f"tests/performance/{name}.rs" not in uncommented:
            with test_file.open("a") as output:
                output.write(f'\ninclude!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/performance/{name}.rs"));\n')
    run_grouped(["rustc", "--version"], timeout=30).check_returncode()
    run_grouped(["lscpu"], timeout=30).check_returncode()
    samples = {"baseline": {}, "optimized": {}}
    with tempfile.TemporaryDirectory(prefix="aerion-performance-") as temporary:
        temporary = Path(temporary)
        revisions = {}
        for name, root in [("baseline", baseline), ("optimized", current)]:
            _rev = run_grouped(["git", "rev-parse", "HEAD"], cwd=root, text=True, stdout=subprocess.PIPE, timeout=30)
            _rev.check_returncode()
            revision = _rev.stdout.strip()
            revisions[name] = revision
            print(f"{name}: {revision}", flush=True)
            # audit21 L09: same-revision comparison is meaningless
            # (build paths differ, so bytes differ anyway).
            if name == "optimized":
                check(revisions["baseline"] != revisions["optimized"],
                      "baseline and candidate are the same revision")
            # Cargo's freshness checks can reuse an artifact across checkouts
            # with different file mtimes when their target directory is shared.
            build(root, temporary / name, temporary / "target" / name)
            fingerprint = hashlib.sha256((temporary / name).read_bytes()).hexdigest()
            print(f"{name} binary SHA256: {fingerprint}", flush=True)
            _lst = run_grouped([str(temporary / name), "--list"], text=True, stdout=subprocess.PIPE, timeout=100)
            _lst.check_returncode()
            listing = _lst.stdout
            check(not results.is_symlink(), "results swapped for symlink")
            (results / f"{name}-tests.txt").write_text(listing)
        check((temporary / "baseline").read_bytes() != (temporary / "optimized").read_bytes(), "Compared identical binaries")
        for round_number in range(6):
            order = ["baseline", "optimized"] if round_number % 2 == 0 else ["optimized", "baseline"]
            for name in order:
                completed = run_grouped(
                    [str(temporary / name), test_filter, "--ignored", "--nocapture", "--test-threads=1"],
                    # audit19 L16: 12 runs must fit the job
                    # timeout (was 900s each vs 30min job).
                    text=True, stdout=subprocess.PIPE, timeout=100,
                )
                completed.check_returncode()
                output = completed.stdout
                check(not results.is_symlink(), "results swapped for symlink")
                (results / f"{name}-{round_number}.log").write_text(output)
                print(f"Round {round_number + 1} {name}\n{output}", flush=True)
                seen_labels = set()
                for label, mib in re.findall(
                        r"PERF (\S+) (-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)(?:\s|$)", output):
                    # Duplicate label in one run would inflate
                    # the sample count and skew the median.
                    check(label not in seen_labels,
                          f"duplicate PERF label {label} in {name} round {round_number}")
                    seen_labels.add(label)
                    value = float(mib)
                    # audit19 L16: 1e999 parses to inf and used
                    # to write invalid JSON (Infinity).
                    check(math.isfinite(value), f"non-finite PERF sample {label}={value} in {name}")
                    check(value >= 0, f"negative PERF sample {label}={value} in {name}")
                    samples[name].setdefault(label, []).append(value)
                check(bool(seen_labels), f"no PERF samples in {name} round {round_number}")
    # No hardcoded case counts (audit13 L-18): adding a
    # benchmark must not require editing this script. Both
    # sides must produce the same non-empty label set.
    check(bool(samples["baseline"]), "No benchmark cases ran")
    check(samples["baseline"].keys() == samples["optimized"].keys(), "Benchmark case sets differ between baseline and optimized")
    scope = (
        "Mieru time-key scans and packet authentication with 128/365/2855 users, with matched and unmatched optional hints. Rates are scans/s or authentications/s, not network throughput."
        if suite == "authentication" else
        "Sudoku authenticated records over in-memory pipes and fresh TCP sessions with 1/128/2838 users. Handshake labels are sessions/s; other labels are plaintext MiB/s. Not Internet throughput."
        if suite == "sudoku" else
        "AnyTLS TLS frames over in-memory pipes; not Internet throughput."
        if suite == "anytls" else
        "AnyTLS TLS frames, Mieru encrypted streams and WebSocket over in-memory pipes; counted relay over pipes/loopback TCP. Not Internet throughput."
        if suite == "transport" else
        "These are in-memory codec benchmarks, not end-to-end network measurements."
    )
    report = [f"# Protocol {suite} performance", "",
              ("Same runner, release build, six alternating rounds; median operations/s."
               if suite == "authentication" else "Same runner, release build, six alternating rounds; median MiB/s of plaintext."),
              scope, "",
              "| Case | Baseline | Optimized | Change |", "|---|---:|---:|---:|"]
    for label in sorted(samples["baseline"]):
        before = samples["baseline"][label]
        after = samples["optimized"][label]
        check(len(before) == len(after) == 6, f"sample count for {label}")
        old, new = statistics.median(before), statistics.median(after)
        change = f"{(new / old - 1) * 100:+.1f}%" if old > 0 else "n/a (zero baseline)"
        safe_label = label.replace("|", "\\|")
        report.append(f"| {safe_label} | {old:.2f} | {new:.2f} | {change} |")
    text = "\n".join(report) + "\n"
    (results / "report.md").write_text(text)
    (results / "samples.json").write_text(json.dumps(samples, indent=2))
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a") as summary:
            summary.write(text)
    print(text)


if __name__ == "__main__":
    main()
