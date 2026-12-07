# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Shivank Garg <shivankg@amd.com>
"""The whole workflow in one command: scan, mark, build, check, report."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

import externs
import inlines
import pastes
import verify
from candidates import tsv_commit, write_tsv
from report import Report
from source import Index, tree_files

WARNING = f"deprecated: {verify.TAG}"
OUTPUTS = (
    ("report.html", "open in a browser; filter by status, kind and tag"),
    ("results.tsv", "one line per candidate: status, name, kind, location,"
                    " tags, section"),
    ("candidates.tsv", "the raw scan, for 'list', 'mark' and 'report'"),
    ("verify.json", "what the build cross-check found"),
    ("build.log", "the build's KUNUSED warnings and its errors"),
)
# Where report locations link to; {commit}, {path} and {line} are filled in.
SOURCE_URL = ("https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/"
              "linux.git/tree/{path}?id={commit}#n{line}")


def git_out(*args, cwd=None):
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True,
                       text=True)
    return r.stdout.strip() if r.returncode == 0 else None


def tree_commit(cwd=None):
    """HEAD, with '-dirty' if tracked files have local changes."""
    head = git_out("rev-parse", "HEAD", cwd=cwd)
    if head and git_out("status", "--porcelain", "--untracked-files=no",
                        cwd=cwd):
        head += "-dirty"
    return head


def describe(commit):
    """'v7.4-rc6 (292ac9b693fa)' or 'v7.4-rc6-12-g1234567890ab' for the
    report's title; None without a commit."""
    if not commit:
        return None
    sha, dirty = commit.split("-dirty")[0], commit.endswith("-dirty")
    tag = git_out("describe", "--tags", "--abbrev=12", "--match", "v[0-9]*",
                  sha)
    name = (tag if tag and sha[:12] in tag else
            f"{tag} ({sha[:12]})" if tag else sha[:12])
    return name + (" with local changes" if dirty else "")


def source_link(template, commit):
    """The report's link template for 'commit', or None when the
    commit is unknown or has local changes."""
    if not template or not commit or commit.endswith("-dirty"):
        return None
    return template.replace("{commit}", commit)


def scan(jobs=None, only=None, extern_dirs=None):
    """Candidates in the tree at the current directory."""
    index = Index(tree_files(), jobs)
    cands = []
    if only != "externs":
        cands += inlines.find(index)
    if only != "inlines":
        cands += externs.find(index, extern_dirs, jobs)
    pastes.settle(index, cands, jobs)
    return cands


def say(msg):
    print(f"kunused: {msg}", flush=True)


def minutes(seconds):
    return f"{seconds / 60:.0f}m" if seconds >= 60 else f"{seconds:.0f}s"


def run_quiet(cmd, cwd):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                       errors="replace")
    if r.returncode:
        sys.exit(f"kunused: '{' '.join(cmd)}' failed:\n{r.stderr[-3000:]}")


def configure(src, build, config, jobs):
    os.makedirs(build, exist_ok=True)
    make = ["make", f"-j{jobs}", f"O={build}"]
    if os.path.isfile(config):
        shutil.copy(config, os.path.join(build, ".config"))
        run_quiet(make + ["olddefconfig"], src)
    else:
        run_quiet(make + [config], src)
    run_quiet([os.path.join(src, "scripts", "config"), "--file",
               os.path.join(build, ".config"), "-d", "WERROR",
               "-e", "DEBUG_INFO_NONE"], src)
    run_quiet(make + ["olddefconfig"], src)


def build_tree(src, build, jobs, log_path, carry=()):
    """Build with make -k, keeping only KUNUSED warnings and errors.
    'carry' are warnings of an earlier build for files make won't
    compile again.  Returns (files compiled, error lines)."""
    kcflags = os.environ.get("KCFLAGS", "")
    cmd = ["make", "-k", f"-j{jobs}", f"O={build}",
           f"KCFLAGS={kcflags} -Wno-error=deprecated-declarations".strip()]
    start = shown = time.monotonic()
    units, errors, seen = 0, [], set(carry)
    tty = sys.stdout.isatty()
    with open(log_path, "w", buffering=1) as log, \
         subprocess.Popen(cmd, cwd=src, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True,
                          errors="replace") as p:
        log.writelines(carry)
        for line in p.stdout:
            if WARNING in line:
                if line not in seen:        # once per header, not per file
                    seen.add(line)
                    log.write(line)
            elif " error: " in line or line.startswith("make") and \
                    "***" in line:
                log.write(line)
                errors.append(line.rstrip())
            elif line.startswith("  CC"):
                units += 1
            now = time.monotonic()
            if now - shown >= (2 if tty else 60):
                shown = now
                msg = (f"  building: {units} files compiled, "
                       f"{len(errors)} error lines, {minutes(now - start)}")
                print("\r" + msg if tty else msg, end="" if tty else "\n",
                      flush=True)
    if tty:
        print()
    return units, errors


def _digest(path):
    with open(path, "rb") as f:
        return hashlib.sha1(f.read()).digest()


def reuse_worktree(src, head):
    """Put a worktree an earlier --keep run left at 'head', unmarked.
    Returns {path: (digest, mtime)} of the files the old run had
    marked, for keep_times(), or None if 'src' can't be reused."""
    if not os.path.isdir(src):
        return None
    common = ("rev-parse", "--path-format=absolute", "--git-common-dir")
    top = git_out("rev-parse", "--show-toplevel", cwd=src)
    if not top or os.path.realpath(top) != os.path.realpath(src) or \
       git_out(*common, cwd=src) != git_out(*common):
        return None
    old = {}
    for f in (git_out("diff", "--name-only", "-z", cwd=src) or "").split("\0"):
        p = os.path.join(src, f)
        if f and os.path.isfile(p):
            old[p] = (_digest(p), os.stat(p).st_mtime_ns)
    if git_out("checkout", "-q", "-f", "--detach", head, cwd=src) is None:
        return None
    marks = os.path.join(src, verify.MARKS_FILE)
    if os.path.exists(marks):
        os.remove(marks)
    return old


def keep_times(old):
    """Give the files that came out of marking as they were before
    their old times back, so make rebuilds only what changed.  Returns
    the files that did change."""
    changed = set()
    for p, (digest, mtime) in old.items():
        if os.path.isfile(p) and _digest(p) == digest:
            os.utime(p, ns=(mtime, mtime))
        else:
            changed.add(p)
    return changed


def last_build(out):
    """(commit, warnings) of the build an earlier run left in 'out', or
    None.  make won't compile unchanged files again, so their warnings
    have to come from here."""
    try:
        commit = tsv_commit(os.path.join(out, "candidates.tsv"))
        with open(os.path.join(out, "build.log"), errors="replace") as f:
            warnings = [line for line in f if WARNING in line]
    except OSError:
        return None
    return (commit, warnings) if commit else None


def carried(src, old, last, head):
    """The warnings of the last build in files that are the same now:
    not changed by marking, nor between the two commits.  A file that
    changed is compiled again and warns again."""
    commit, warnings = last
    changed = keep_times(old)
    now = git_out("diff", "--name-only", "-z", cwd=src) or ""
    changed |= {os.path.join(src, f) for f in now.split("\0") if f} - set(old)
    if commit != head:
        moved = git_out("diff", "--name-only", "-z", commit, head, cwd=src)
        if moved is None:
            return None
        changed |= {os.path.join(src, f) for f in moved.split("\0") if f}
    return [w for w in warnings if w.split(":", 1)[0] not in changed], \
        len(old) - len(changed & set(old))


def remove_worktree(src):
    if os.path.exists(src):
        git_out("worktree", "remove", "--force", src)
        if os.path.exists(src):
            sys.exit(f"kunused: {src} exists and is not a worktree of "
                     "this tree; remove it or pick another -o")


def run(args):
    start = time.monotonic()
    out = args.output or os.path.join(os.path.dirname(os.getcwd()),
                                      "kunused-out")
    os.makedirs(out, exist_ok=True)
    jobs = args.jobs or os.cpu_count()
    path = {f: os.path.join(out, f) for f, _ in OUTPUTS}
    ver = None

    if args.no_build:
        for f in ("verify.json", "build.log"):      # from an earlier run
            if os.path.exists(path[f]):
                os.remove(path[f])
        say("scanning the whole tree")
        cands = scan(jobs)
        with open(path["candidates.tsv"], "w") as f:
            write_tsv(cands, f, tree_commit())
    else:
        top, head = os.getcwd(), git_out("rev-parse", "HEAD")
        if not head:
            sys.exit("kunused: 'run' needs a git checkout of the kernel")
        if tree_commit() != head:
            say(f"local changes are left out: the scan and build use "
                f"HEAD ({head[:12]})")
        src, build = os.path.join(out, "src"), os.path.join(out, "build")
        last = last_build(out) if args.keep else None
        old = reuse_worktree(src, head) if last else None
        if old is not None:
            say(f"reusing the worktree {src} and the build {build}")
        else:
            remove_worktree(src)
            git_out("worktree", "prune")
            if git_out("worktree", "add", "--detach", src, head) is None:
                sys.exit(f"kunused: could not create a worktree at {src}")
        os.chdir(src)

        say(f"scanning the whole tree at {head[:12]}")
        cands = scan(jobs)
        with open(path["candidates.tsv"], "w") as f:
            write_tsv(cands, f, head)
        n, files, _ = verify.mark(src, cands, jobs)
        say(f"{len(cands)} candidates; marked {n} sites in {files} files")
        carry = ()
        if old is not None:
            got = carried(src, old, last, head)
            if got is None:
                sys.exit(f"kunused: can't compare {last[0][:12]} with "
                         f"{head[:12]}; run without --keep")
            carry, kept = got
            say(f"{kept} of them are unchanged since the last run; "
                f"{len(carry)} warnings carried over")

        say(f"configuring {args.config} in {build}")
        configure(src, build, args.config, jobs)
        how = ("only what changed" if old is not None
               else "this is a full kernel build")
        say(f"building with -j{jobs}; {how}")
        units, errors = build_tree(src, build, jobs, path["build.log"],
                                   carry)
        say(f"compiled {units} files")
        if errors:
            say(f"{len(errors)} error lines; files that failed don't count "
                "as compiled. First ones:")
            for e in errors[:5]:
                print("   ", e[:150])

        ver = verify.check(src, build, path["build.log"])
        ver["config"] = os.path.basename(args.config)
        ver["commit"] = head
        with open(path["verify.json"], "w") as f:
            json.dump(ver, f, indent=1)
        if not ver["compiled"]:
            say("the build compiled none of the candidates; see build.log."
                " The report is not cross-checked.")
            ver = None

    commit = head if not args.no_build else tree_commit()
    rep = Report(cands, ver, version=describe(commit),
                 source_url=source_link(args.source_url, commit))
    with open(path["report.html"], "w") as f:
        f.write(rep.html())
    with open(path["results.tsv"], "w") as f:
        f.write(rep.tsv())
    print()
    print(rep.text())

    if not args.no_build:
        os.chdir(top)
        if args.keep:
            say(f"kept the worktree {src} and the build {build}")
        else:
            remove_worktree(src)
            shutil.rmtree(build, ignore_errors=True)
    print(f"\nDone in {minutes(time.monotonic() - start)}. In {out}:")
    for f, what in OUTPUTS:
        if os.path.exists(path[f]):
            print(f"  {f:<15} {what}")
