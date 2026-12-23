#!/usr/bin/env python3
"""Writes the public source tree, without tests, from the committed state of this repository.

Usage: python3 scripts/public/export.py <empty output directory>

Every edit must find its text exactly once, so a changed document fails the export instead of leaking a reference.
"""
import io
import pathlib
import re
import subprocess
import sys
import tarfile

PRIVATE = re.compile(
    r"(_test\.go$|(^|/)testdata/|^scripts/(?!kb/)|^docs/quality/|^docs/test/|^docs/adr/0003-|^CLAUDE\.md$|^\.github/)"
)


def edit(root, name, old, new):
    path = root / name
    text = path.read_text(encoding="utf-8")
    if len(re.findall(old, text, re.M)) != 1:
        sys.exit(f"{name}: expected exactly one match of {old!r}")
    path.write_text(re.sub(old, lambda _: new, text, flags=re.M), encoding="utf-8")


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    repo = pathlib.Path(__file__).resolve().parents[2]
    out = pathlib.Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        sys.exit(f"{out} is not empty")
    archive = subprocess.run(["git", "-C", str(repo), "archive", "HEAD"], check=True, capture_output=True).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(out, members=[m for m in tar.getmembers() if m.isfile() and not PRIVATE.search(m.name)])

    public = repo / "scripts" / "public"
    (out / ".github" / "workflows").mkdir(parents=True)
    for name in ("build.yml",):
        (out / ".github" / "workflows" / name).write_bytes((public / name).read_bytes())
    (out / ".github" / "dependabot.yml").write_bytes((repo / ".github" / "dependabot.yml").read_bytes())

    # The release workflow builds and signs only; the tests run in the private repository before the export.
    release = (repo / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    head, jobs = release.split("\njobs:\n", 1)
    on_main = jobs[jobs.index("  on-main:\n"):jobs.index("  upgrade-fixture:\n")]
    build = jobs[jobs.index("  build:\n"):]
    build, count = re.subn(r"needs: \[gate, windows-test, on-main, upgrade-fixture\]", "needs: [on-main]", build)
    if count != 1:
        sys.exit("release.yml: the build job's needs changed")
    head = re.sub(r"^# Pushing a tag.*?\n(?=# binaries)", "# Pushing a tag like v1.3.0 triggers this: confirm the tag is on main, then build the four platform\n", head, flags=re.M | re.S)
    (out / ".github" / "workflows" / "release.yml").write_text(f"{head}\njobs:\n{on_main}{build}", encoding="utf-8")

    edit(out, "README.md", r"^Release gate `scripts/gate\.sh`:.*?How the pieces fit together", "How the pieces fit together")
    edit(out, "README.md", r" See the quality self-assessment in \[docs/quality\].*?in \[docs/test\]\(docs/test\)\.", "")
    edit(out, "README.md", r"have only unit tests and lab data and have not run", "have only lab data and have not run")
    edit(out, "README.md", r"Windows has CI tests but has not run", "Windows has not run")
    edit(out, "README.md", r"^- The self-assessment in `docs/quality`.*\n", "")

    table = out / "COMPATIBILITY.md"
    lines = table.read_text(encoding="utf-8").split("\n")
    rows = [i for i, line in enumerate(lines) if line.startswith("|")]
    if not rows or lines[rows[0]] != "| What | Promise | Enforced by |":
        sys.exit("COMPATIBILITY.md: the table changed")
    for i in rows:
        lines[i] = lines[i].rstrip("|").rsplit("|", 1)[0] + "|"
    table.write_text("\n".join(lines), encoding="utf-8")

    edit(out, "docs/adr/README.md", r"^\| \[0003\].*\n", "")
    edit(out, "internal/kb/README.md", r"^Keyword entries are \"executable\":.*\n\n", "")
    edit(out, "internal/kb/README.md", r"\n^After generation, `go test \./internal/kb` checks:[\s\S]*\Z", "")

    edit(out, "docs/adr/0004-dcasset-link-only.md", r"^- The address is a new field, so the frozen.*\n", "- The address is a new field.\n")
    edit(out, ".github/workflows/release.yml", r" Otherwise the README, fixtures, and toolchain on main", " Otherwise the README and toolchain on main")


if __name__ == "__main__":
    main()
