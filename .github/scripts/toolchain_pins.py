#!/usr/bin/env python3
"""Toolchain pin guard (audit20-24 L11/L15).

Every workflow/composite-action toolchain pin must agree with
rust-toolchain.toml (channel), except the msrv job which pins
Cargo.toml rust-version. Extracted to a script so every entry
job (including the performance dispatch, which skips
library-tests) runs the same guard.
"""
import glob
import os
import re
import sys
import tomllib

# audit25 L07: resolve the repo root from this script (or cwd)
# instead of assuming cwd is the root.
def _find_root():
    starts = [os.path.dirname(os.path.abspath(__file__)), os.getcwd()]
    for start in starts:
        d = start
        for _ in range(6):
            if os.path.isfile(os.path.join(d, 'rust-toolchain.toml')) \
                    and os.path.isfile(os.path.join(d, 'Cargo.toml')):
                return d
            parent = os.path.dirname(d)
            if parent == d:
                break
            d = parent
    sys.exit('cannot locate repo root (rust-toolchain.toml + Cargo.toml)')

ROOT = _find_root()
os.chdir(ROOT)
try:
    channel = tomllib.load(open('rust-toolchain.toml', 'rb'))['toolchain']['channel']
    msrv = tomllib.load(open('Cargo.toml', 'rb'))['package']['rust-version']
except (KeyError, TypeError) as e:
    sys.exit(f'toolchain guard: missing channel/rust-version: {e}')
if not channel or not msrv:
    sys.exit('toolchain guard: empty channel/rust-version')
values = []
files = (glob.glob('.github/workflows/*.yml')
         + glob.glob('.github/workflows/*.yaml')
         + glob.glob('.github/actions/**/action.yml', recursive=True)
         + glob.glob('.github/actions/**/action.yaml', recursive=True)
         + glob.glob('scripts/*.sh') + glob.glob('scripts/lib/*.sh')
         + glob.glob('workflows/*.py') + glob.glob('Dockerfile*')
         + glob.glob('.github/scripts/*.py'))


def strip_comment(line):
    quote = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote == "'":
            if ch == "'":
                # YAML single-quote escape is a doubled quote.
                if i + 1 < len(line) and line[i + 1] == "'":
                    i += 2
                    continue
                quote = None
        elif quote == '"':
            if ch == '\\':
                i += 2
                continue
            if ch == '"':
                quote = None
        elif ch in "'\"":
            # An apostrophe inside a plain word (don't) does not
            # open a quoted scalar.
            if i == 0 or not (line[i - 1].isalnum() or line[i - 1] == '_'):
                quote = ch
        elif ch == '#' and (i == 0 or line[i - 1] in ' \t'):
            return line[:i]
        i += 1
    return line


# Word-boundary key match: my_toolchain / toolchain_name are
# not pins (audit24 L15).
pin_re = re.compile(
    r"""(?<![A-Za-z0-9_-])['"]?(?:toolchain|RUSTUP_TOOLCHAIN)['"]?\s*:\s*(?:'([^']*)'|"([^"]*)"|([^\s,}\]#]+))""")
assign_re = re.compile(
    r"""(?<![A-Za-z0-9_-])RUSTUP_TOOLCHAIN\s*=\s*(?:'([^']*)'|"([^"]*)"|([^\s;|&]+))""")
# audit26 M12: skip flag pairs (--profile minimal, --path X,
# --component Y, boolean flags) before the version token.
rustup_re = re.compile(
    r"""\brustup\s+(?:toolchain\s+)?(?:install|default|override\s+set)\s+(?:--(?:profile|path|component|target|host)(?:=\S+|\s+\S+)\s+|--[a-zA-Z][a-zA-Z-]*\s+)*(?:'([^']*)'|"([^"]*)"|([^\s;|&]+))""")
# cargo +<ver> / rustup run <ver> cargo forms (audit24 L15).
cargo_plus_re = re.compile(r"""\bcargo\s+\+([^\s;|&]+)""")
rustup_run_re = re.compile(r"""\brustup\s+run\s+(?:'([^']*)'|"([^"]*)"|([^\s;|&]+))\s+(?:cargo|rustc|rustdoc|clippy-driver|cargo-clippy|rustfmt)\b""")
anchor_def_re = re.compile(r"""&([A-Za-z0-9_-]+)\s+(?:'([^']*)'|"([^"]*)"|([^\s,}\]#]+))""")

def normalize_pin(v):
    # audit28 L14: 1.90-x86_64-unknown-linux-gnu == 1.90.
    m = re.fullmatch(r"(\d+\.\d+(?:\.\d+)?|stable|beta|nightly(?:-\d{4}-\d{2}-\d{2})?)-[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)+", v)
    return m.group(1) if m else v


for f in files:
    if os.path.abspath(f) == os.path.abspath(__file__):
        continue
    job = None
    pending = False
    flow_depth = 0
    anchors = {}
    lines = [strip_comment(raw.rstrip('\n')) for raw in open(f)]
    var_defs = {}
    for _l in lines:
        _m = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(?:'([^']*)'|\"([^\"]*)\"|([^\s;|&]+))", _l)
        if _m:
            var_defs[_m.group(1)] = next(g for g in _m.groups()[1:] if g is not None)
    for line in lines:
        # audit25 L07: anchors apply from their definition
        # point onward (YAML semantics), not whole-file.
        for groups in anchor_def_re.findall(line):
            vals = [g for g in groups[1:] if g]
            if vals:
                anchors[groups[0]] = vals[0]
        m = re.match(r"^  ['\"]?([A-Za-z0-9_-]+)['\"]?\s*:\s*(?:\{.*)?$", line)
        if m and '/actions/' not in f and m.group(1) not in ('jobs', 'on', 'env', 'permissions', 'concurrency', 'defaults'):
            job = m.group(1)
        if pending:
            v = line.strip().strip("'\"")
            if v:
                # A following YAML key is not the block scalar
                # content: the pin value was empty.
                if re.match(r"^[A-Za-z0-9_-]+\s*:", v):
                    values.append((f, job, '<empty-block-scalar>'))
                else:
                    values.append((f, job, v))
                pending = False
            continue
        # Merge keys alone are not toolchain drift; pins in
        # the anchored mapping are scanned as ordinary lines.
        # Block scalar with indentation indicator (>2, |2-, >-2).
        if re.search(r"""['"]?(?:toolchain|RUSTUP_TOOLCHAIN)['"]?\s*:\s*[>|](?:[+-]?[0-9]?|[0-9][+-]?)\s*$""", line):
            pending = True
            continue
        for regex in (pin_re, assign_re, rustup_re, cargo_plus_re, rustup_run_re):
            for groups in regex.findall(line):
                if isinstance(groups, str):
                    v = groups
                else:
                    v = next(g for g in groups if g != '')
                if v.startswith('*') and v[1:] in anchors:
                    v = anchors[v[1:]]
                elif v.startswith('&'):
                    continue
                # audit27: expression pins (${{ ... }}) are
                # not statically resolvable; truly skip them
                # instead of false-redding as drift.
                if '${{' in v:
                    continue
                if v.startswith('$'):
                    # audit28 L14: resolve same-file $VAR pins.
                    _name = v.strip('${}').split(':-')[0].split('-')[0]
                    if _name in var_defs:
                        v = var_defs[_name]
                    else:
                        continue
                v = normalize_pin(v)
                # audit27: unknown flag with a value
                # (`--foo bar 1.85`) captures `bar`; when a
                # real version token follows, bar is the
                # flag's value, not a pin.
                if regex is rustup_re and not re.fullmatch(
                        r"\d+\.\d+(\.\d+)?(-[A-Za-z0-9_.-]+)?|stable|beta|nightly", v) \
                        and re.search(r"(?<![\w.])\d+\.\d+(\.\d+)?(?![\w.])", line):
                    pass
                else:
                    values.append((f, job, v))
                # audit27: `rustup toolchain install A B`
                # pins both; check every version-like token
                # after the first on the same command.
                if regex is rustup_re:
                    for tok in re.findall(r"[^\s;|&]+", line):
                        tok = tok.strip("'\"")
                        if re.fullmatch(r"\d+\.\d+(\.\d+)?(-[A-Za-z0-9_.-]+)?|stable|beta|nightly(-\d{4}-\d{2}-\d{2})?", tok) \
                                and normalize_pin(tok) != v:
                            values.append((f, job, normalize_pin(tok)))
        # audit26 L05: an expression pin (${{ ... }}) cannot be
        # resolved statically; do not false-red it as drift.
        # Multiline flow mapping: pins on continuation lines
        # are caught by pin_re above regardless of depth; the
        # depth tracking only documents the shape is handled.
        flow_depth += line.count('{') - line.count('}')

if not values:
    sys.exit('no workflow toolchain pins found; guard is blind')
bad = [(f, j, v) for f, j, v in values
       if v != (msrv if j == 'msrv' else channel)]
if bad:
    sys.exit(f'toolchain drift: channel={channel} msrv={msrv} offenders={bad}')
if channel not in [v for _, _, v in values] or msrv not in [v for _, _, v in values]:
    sys.exit(f'toolchain pins missing channel/msrv: channel={channel} msrv={msrv} values={values}')
print(f'toolchain pins OK: channel={channel} msrv={msrv} ({len(values)} pins)')
