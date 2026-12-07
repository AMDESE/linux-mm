# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Shivank Garg <shivankg@amd.com>
"""Cross-check candidates against a real kernel build.

'mark' prefixes every definition and declaration of every candidate in a
scratch worktree with __attribute__((__deprecated__("KUNUSED"))), on the
same line so line numbers do not move.  After building that worktree with
warnings allowed, the compiler has reported every reference it compiled.
'check' sorts those warnings into:

  chain     inside the body of another candidate (expected)
  export    an EXPORT_SYMBOL*() line (expected)
  real use  anything else: the scanner was wrong about that name

The compiler never sees assembly, inline asm strings or objects renamed
by objcopy, so 'check' also reads every object's undefined symbols: a
candidate another object links against is a real use too.  It then works
out which candidates live in files the build compiled at all.
"""
import json
import os
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor

import externs
from source import brace_body, lex, tree_files, unprefixed

TAG = "KUNUSED"
# Every mark starts with MARK; the message names the candidate, since a
# macro may rename the symbol the compiler warns about.
MARK = f'__attribute__((__deprecated__("{TAG}'


def mark_attr(name):
    return f'{MARK} {name}"))) '
MARKS_FILE = ".kunused-marks.json"
# The build verifies checksums of these generated headers.
UNMARKABLE = ("include/linux/atomic/",)


def stmt_start(lines, idx, want_static):
    """Index of the line where the declaration containing lines[idx] starts."""
    for i in range(idx, max(idx - 5, -1), -1):
        s = lines[i].lstrip()
        if i < idx:
            p = lines[i].rstrip()
            if not p or p.endswith((";", "}", "{", "*/", "\\")) or \
               s.startswith(("#", "//")) or \
               (i > 0 and lines[i - 1].rstrip().endswith("\\")):
                return None if want_static else i + 1
        if s.startswith(MARK) or (want_static and s.startswith("static")):
            return i
    return None if want_static else idx


def body_range(text, line):
    """(first, last) line of the {...} body of the definition at 'line'."""
    lexed = lex(text)
    off = sum(len(l) + 1 for l in lexed.split("\n")[:line - 1])
    m = re.compile(r"\)\s*(?:__\w+\s*(?:\([^()]*\))?\s*)*\{").search(lexed, off)
    if not m or lexed.count("\n", off, m.start()) > 6:
        return None
    body = brace_body(lexed, m.end() - 1)
    first = lexed.count("\n", 0, m.end() - 1) + 1
    return first, first + body.count("\n")


class Files:
    """Line-level view of files under 'root', written back on demand."""

    def __init__(self, root):
        self.root, self.cache, self.dirty = root, {}, set()

    def lines(self, path):
        if path not in self.cache:
            with open(os.path.join(self.root, path), encoding="utf-8",
                      errors="surrogateescape") as f:
                self.cache[path] = f.read().split("\n")
        return self.cache[path]

    def mark(self, path, idx, name):
        lines = self.lines(path)
        if MARK in lines[idx]:
            return
        body = lines[idx].lstrip()
        lines[idx] = lines[idx][:len(lines[idx]) - len(body)] + \
            mark_attr(name) + body
        self.dirty.add(path)

    def write(self):
        for path in self.dirty:
            with open(os.path.join(self.root, path), "w", encoding="utf-8",
                      errors="surrogateescape") as f:
                f.write("\n".join(self.cache[path]))


def mark(worktree, cands, jobs=None):
    """Mark 'cands' in 'worktree'.  Returns (definition sites recorded,
    files changed, sites that could not be marked)."""
    os.chdir(worktree)
    tree, marks, skipped = Files("."), [], []
    ext = []
    for c in cands:
        if c.kind != "inline":
            ext.append(c)
            continue
        if "uapi" in c.tags:
            continue
        for path, line in c.sites:
            if path.startswith(("tools/",) + UNMARKABLE):
                continue
            lines = tree.lines(path)
            i = stmt_start(lines, line - 1, True)
            if i is None:
                skipped.append(f"{c.name} {path}:{line}")
                continue
            tree.mark(path, i, c.name)
            marks.append({"name": c.name, "kind": c.kind, "file": path,
                          "line": line, "tags": c.tags,
                          "body": body_range("\n".join(lines), line)})

    files = [f for f in tree_files()
             if f.endswith((".c", ".h")) and not f.startswith("tools/")]
    hits = externs.grep(files, {c.name for c in ext}, jobs)
    for c in ext:
        path, line = c.sites[0]
        lines = tree.lines(path)
        tree.mark(path, stmt_start(lines, line - 1, False), c.name)
        marks.append({"name": c.name, "kind": c.kind, "file": path,
                      "line": line, "tags": c.tags,
                      "body": None if c.kind == "variable" else
                      body_range("\n".join(lines), line)})
        for h, decl in hits[c.name]:            # prototypes, stubs, externs
            f, ln, code = h.split(":", 2)
            if not decl or (f, int(ln)) == (path, line) or \
               re.match(r"\s*(/\*|\*|//|#)", code) or "EXPORT_SYMBOL" in code:
                continue
            stub = re.match(r"\s*static\s", code) is not None
            i = stmt_start(tree.lines(f), int(ln) - 1, stub)
            if i is not None:
                tree.mark(f, i, c.name)

    tree.write()
    if os.path.exists(MARKS_FILE):          # marking again adds to the list
        seen = {(m["name"], m["file"], m["line"]) for m in marks}
        with open(MARKS_FILE) as f:
            marks += [m for m in json.load(f)
                      if (m["name"], m["file"], m["line"]) not in seen]
    with open(MARKS_FILE, "w") as f:
        json.dump(marks, f)
    return len(marks), len(tree.dirty), skipped


def _norm(root, build, p):
    i = p.find(root + "/")
    if i >= 0:
        return os.path.normpath(p[i + len(root) + 1:])
    return os.path.relpath(os.path.realpath(os.path.join(build, p)), root)


def compiled_files(root, build):
    """Source files the build read, from kbuild's .*.cmd dependency files."""
    raw = set()
    tok = re.compile(r"[^\s:\\$()]+\.[chS]\b")
    for d, _, files in os.walk(build):
        for fn in files:
            if fn.endswith(".cmd") and fn.startswith("."):
                with open(os.path.join(d, fn), errors="replace") as f:
                    raw.update(tok.findall(f.read()))
    return {_norm(root, build, t) for t in raw}


def nm_tool():
    if os.environ.get("NM"):
        return os.environ["NM"]
    if os.environ.get("LLVM"):
        return "llvm-nm"
    return os.environ.get("CROSS_COMPILE", "") + "nm"


def symbols(objs):
    """[(object, type, name)] for every symbol of 'objs'."""
    r = subprocess.run([nm_tool(), "-A", "--no-sort", *objs],
                       capture_output=True, text=True, errors="replace")
    out = []
    for line in r.stdout.splitlines():
        f = line.split()
        if len(f) >= 2:
            out.append((f[0].split(":", 1)[0], f[-2], f[-1]))
    return out


def all_symbols(objs, jobs=None):
    with ThreadPoolExecutor(jobs or os.cpu_count()) as ex:
        return [s for ss in ex.map(symbols, [objs[i:i + 256] for i in
                                             range(0, len(objs), 256)])
                for s in ss]


def object_source(root, build, obj):
    """The .c or .S an object was built from: foo.o, or foo.pi.o after
    objcopy.  None for linked and generated objects."""
    rel = os.path.relpath(obj, build)[:-2]
    for base in (rel, rel.rsplit(".", 1)[0]):
        for ext in (".c", ".S"):
            if os.path.isfile(os.path.join(root, base + ext)):
                return base + ext
    return None


def link_refs(root, build, names):
    """({name: (location, code)}, defined).  The first has each of 'names'
    that some object references without defining it: a call or load from
    assembly, inline asm or another object, none of which the deprecated
    mark can see.  'defined' has every name some object defines, so a
    candidate whose file was compiled with its definition left out, under
    '#if 0' say, can be told apart.  PREFIX + NAME from objcopy
    --prefix-symbols and the NAME.part.0, .isra.0, .constprop.0, .cold,
    .llvm.N clones count as NAME.  A line that only exports the symbol
    does not count."""
    objs = []
    for d, _, files in os.walk(build):
        objs += [os.path.join(d, f) for f in files if f.endswith(".o") and
                 not f.endswith(".mod.o") and f != ".vmlinux.export.o"]
    found = all_symbols(objs)
    defined = set()
    for _, typ, sym in found:
        if typ not in "Uvw":
            base = sym.split(".", 1)[0]
            defined.add(base)
            defined.add(unprefixed(base))
    names, out = set(names), {}
    for obj, typ, sym in found:
        if typ != "U":
            continue
        base = sym.split(".", 1)[0]
        name = base if base in names else unprefixed(base)
        if name not in names or name in out:
            continue
        src = object_source(root, build, obj)
        if not src:
            continue
        with open(os.path.join(root, src), errors="replace") as f:
            lines = f.read().split("\n")
        hits = [(i, l.strip()) for i, l in enumerate(lines, 1)
                if re.search(rf"\b(?:{re.escape(base)}|{re.escape(name)})\b",
                             l)]
        if hits and all("EXPORT_SYMBOL" in code for _, code in hits):
            continue
        uses = [h for h in hits if "EXPORT_SYMBOL" not in h[1]]
        out[name] = ((f"{src}:{uses[0][0]}", uses[0][1]) if uses else
                     (src, f"references {sym}"))
    return out, defined


def read_config(build):
    """{CONFIG_FOO: value} from the build's .config."""
    out = {}
    try:
        with open(os.path.join(build, ".config")) as f:
            for line in f:
                m = re.match(r"(CONFIG_\w+)=(.*)", line)
                if m:
                    out[m.group(1)] = m.group(2)
    except OSError:
        pass
    return out


COND_TOKEN_RE = re.compile(r"&&|\|\||[!()]|\w+|\S")


class Unknown(Exception):
    pass


def cond_value(expr, config):
    """An #if expression's value under 'config': True, False, or None when
    it needs more than CONFIG_ options, 0 and 1, defined(), IS_ENABLED(),
    IS_BUILTIN(), IS_MODULE(), '!', '&&', '||' and parentheses."""
    toks, pos = COND_TOKEN_RE.findall(expr), 0

    def take():
        nonlocal pos
        if pos >= len(toks):
            raise Unknown
        pos += 1
        return toks[pos - 1]

    def option(test, name):
        if not name.startswith("CONFIG_"):
            raise Unknown
        if name.endswith("_MODULE") and config.get(name[:-7]) == "m":
            val = "m"
        else:
            val = config.get(name)
        if test == "defined":
            return val is not None and not (val == "m" and
                                            not name.endswith("_MODULE"))
        return {"IS_ENABLED": val in ("y", "m"), "IS_BUILTIN": val == "y",
                "IS_MODULE": val == "m"}[test]

    def primary():
        t = take()
        if t == "!":
            return not primary()
        if t == "(":
            v = either()
            if take() != ")":
                raise Unknown
            return v
        if t in ("defined", "IS_ENABLED", "IS_BUILTIN", "IS_MODULE"):
            paren = pos < len(toks) and toks[pos] == "("
            if paren:
                take()
            if t != "defined" and not paren:
                raise Unknown
            v = option(t, take())
            if paren and take() != ")":
                raise Unknown
            return v
        if t.isdigit():
            return int(t) != 0
        raise Unknown

    def both():
        v = primary()
        while pos < len(toks) and toks[pos] == "&&":
            take()
            v = primary() and v
        return v

    def either():
        v = both()
        while pos < len(toks) and toks[pos] == "||":
            take()
            v = both() or v
        return v

    try:
        v = either()
        return v if pos == len(toks) else None
    except Unknown:
        return None


DIRECTIVE_RE = re.compile(r"[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b"
                          r"(.*)")


def disabled_lines(text, config):
    """Lines of 'text' (lexed) inside an #if branch that 'config' rules
    out.  Conditions it cannot evaluate count as maybe taken."""
    out, stack = set(), []          # [(this branch, some branch taken)]
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        line, n = lines[i], i + 1
        while line.endswith("\\") and i + 1 < len(lines):
            i += 1
            line = line[:-1] + " " + lines[i]
        i += 1
        m = DIRECTIVE_RE.match(line)
        if not m:
            if any(cur is False for cur, _ in stack):
                out.add(n)
            continue
        kind, expr = m.group(1), m.group(2).strip()
        if kind in ("if", "ifdef", "ifndef"):
            if kind == "if":
                v = cond_value(expr, config)
            else:
                v = cond_value(f"defined({expr.split()[0]})", config) \
                    if expr else None
                if kind == "ifndef" and v is not None:
                    v = not v
            stack.append((v, v))
        elif not stack:
            continue
        elif kind == "elif":
            _, taken = stack[-1]
            v = cond_value(expr, config)
            if taken is True or v is False:
                cur = False
            elif taken is False:
                cur = v
            else:
                cur = None
            stack[-1] = (cur, True if taken or cur else
                         (False if taken is False and v is False else None))
        elif kind == "else":
            _, taken = stack[-1]
            stack[-1] = (None if taken is None else not taken, True)
        else:
            stack.pop()
    return out


def build_name(build):
    """'Linux/x86 7.3.0-rc7' from the .config header, if there is one."""
    try:
        with open(os.path.join(build, ".config")) as f:
            for line in f:
                m = re.match(r"# (Linux/\S+ \S+) Kernel Configuration", line)
                if m:
                    return m.group(1)
    except OSError:
        pass
    return "kernel"


def check(worktree, build, log):
    """Classify the build's warnings; returns the result dict."""
    root = os.path.realpath(worktree)
    build = os.path.realpath(build)
    with open(os.path.join(root, MARKS_FILE)) as f:
        marks = json.load(f)
    bodies, by_name = {}, {}
    for m in marks:
        if m["body"]:
            bodies.setdefault(m["file"], []).append((m["body"], m["name"]))
        if not m["file"].startswith(UNMARKABLE):
            by_name.setdefault(m["name"], []).append(m)

    warn_re = re.compile(r"^(\S+?):(\d+):\d+: (?:warning|error): "
                         rf"['\u2018](\w+)['\u2019] is deprecated: "
                         rf"{TAG}(?: (\w+))? \[")
    seen, counts, real = set(), {"chain": 0, "export": 0}, {}
    tree = Files(root)
    with open(log, errors="replace") as f:
        for line in f:
            if f"deprecated: {TAG}" not in line:
                continue
            w = warn_re.match(line)
            if not w:
                continue
            path, ln = _norm(root, build, w.group(1)), int(w.group(2))
            name = w.group(4) or w.group(3)
            if (path, ln, name) in seen:
                continue
            seen.add((path, ln, name))
            try:
                code = tree.lines(path)[ln - 1].strip()
            except (OSError, IndexError):
                code = ""
            if any(a <= ln <= b for (a, b), _ in bodies.get(path, ())):
                counts["chain"] += 1
            elif "EXPORT_SYMBOL" in code:
                counts["export"] += 1
            else:
                real.setdefault(name, []).append((f"{path}:{ln}", code))

    linked, defined = link_refs(root, build, {
        n for n, ms in by_name.items() if ms[0]["kind"] != "inline"} -
        set(real))
    for name, use in linked.items():
        real.setdefault(name, []).append(use)
    counts["link"] = len(linked)

    # Compiled means the definition was: a function or variable must be
    # in some object, an inline outside every #if branch .config rules
    # out (its code may be inlined away, so no object shows it).
    files, config, off = compiled_files(root, build), read_config(build), {}

    def compiled(m):
        if m["file"] not in files:
            return False
        if m["kind"] != "inline":
            return m["name"] in defined
        if m["file"] not in off:
            off[m["file"]] = disabled_lines(
                lex("\n".join(tree.lines(m["file"]))), config)
        return m["line"] not in off[m["file"]]

    built = {n for n, ms in by_name.items()
             if n in real or any(compiled(m) for m in ms)}
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root,
                          capture_output=True, text=True).stdout.strip()
    return {
        "build": build_name(build),
        "commit": head or None,
        "compiled": len(built),
        "built": sorted(built),
        "confirmed": sorted(built - set(real)),
        "real_use": {n: sorted(u)[0] for n, u in sorted(real.items())},
        "not_built": sorted(set(by_name) - built),
        "warnings": dict(counts, real_use=sum(map(len, real.values()))),
    }


def merge(results):
    """Several builds of the same scan as one result, e.g. other
    architectures or configs.  A candidate is confirmed when some build
    compiled it and no build found a use."""
    if len(results) == 1:
        return results[0]
    commits = {r.get("commit") for r in results} - {None}
    if len(commits) > 1:
        raise SystemExit("kunused: the --verify results are from different "
                         "commits: " + ", ".join(sorted(c[:12]
                                                        for c in commits)))
    real = {}
    for r in results:
        for name, use in r["real_use"].items():
            real.setdefault(name, use)
    built = set().union(*(set(r.get("built", r["confirmed"])) |
                          set(r["real_use"]) for r in results))
    return {
        "build": " and ".join(f"{r['build']} {r.get('config', '')}".strip()
                              for r in results),
        "builds": len(results),
        "commit": commits.pop() if commits else None,
        "compiled": len(built),
        "built": sorted(built),
        "confirmed": sorted(set().union(*(r["confirmed"] for r in results))
                            - set(real)),
        "real_use": real,
        "not_built": sorted(set.intersection(*(set(r["not_built"])
                                               for r in results))),
        "warnings": {k: sum(r["warnings"].get(k, 0) for r in results)
                     for k in ("chain", "export", "real_use", "link")},
    }
