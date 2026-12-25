"""Offline release checks for a clean package or the Git index."""
import argparse
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def git(*args):
    return subprocess.check_output(["git",*args],cwd=ROOT)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--index",action="store_true",help="Inspect staged blobs, not working copies")
    parser.add_argument("--final",action="store_true",help="Require Phase 9 links and PDF")
    args=parser.parse_args()
    names=set((ROOT/"release-files.txt").read_text(encoding="utf-8").splitlines())
    required={"README.md","release-files.txt","requirements.txt","requirements-e06.txt",
              "app.py","results/reference/raw.csv","docs/references.md","scripts/verify_results.py"}
    failed=[]
    if not required <= names:
        failed.append("Incomplete manifest")
    if args.index:
        if Path(git("rev-parse","--show-toplevel").decode().strip()).resolve()!=ROOT:
            sys.exit("Initialize Git at the extracted project root")
        staged={p.decode() for p in git("ls-files","-z").split(b"\x00") if p}
        failed.extend("Index differs: "+p for p in sorted(staged ^ names))
        if any(row.startswith((b"120000",b"160000")) for row in git("ls-files","-s","-z").split(b"\x00")):
            failed.append("Symlink or submodule in index")
    def read(p):
        return git("show",":"+p) if args.index else (ROOT/p).read_bytes()
    for p in sorted(names):
        file=ROOT/p
        if not re.fullmatch(r"[a-zA-Z0-9_./-]+",p) or ".." in p or not file.resolve().is_relative_to(ROOT):
            failed.append("Unsafe path")
            continue
        if file.is_symlink() or not file.is_file() or (args.index and p not in staged):
            failed.append("Missing or linked: "+p)
            continue
        if re.search(r"(^|/)(secrets|data|upload|\.idea|\.git|\.env[^/]*)($|/)|\.(pem|der|key|pub|hpq|pfx|p12|zip|log)$",p,re.I):
            failed.append("Excluded path: "+p)
            continue
        content=read(p)
        if re.search(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{35,}|sk-[A-Za-z0-9_-]{35,}",content):
            failed.append("Possible credential: "+p)
    if failed:
        sys.exit("\n".join(failed))
    md=read("README.md").decode("utf-8")
    for target in re.findall(r"\]\(([^)]+)\)",md):
        if not target.startswith(("https://","http://","#")) and target not in names:
            failed.append("Unlisted README link: "+target)
    if args.final:
        pdf="report/final_report.pdf"
        if pdf not in names or not read(pdf).startswith(b"%PDF-") or f"]({pdf})" not in md:
            failed.append("Final report missing or not linked")
        if not re.search(r"\[Presentation video\]\(https://(?!replace-with-real-video-link)[^ )]+\)",md):
            failed.append("Presentation video URL missing")
        if "pending" in md.lower() or "pending" in read("report/README.md").decode().lower():
            failed.append("Update pending submission status")
    if failed:
        sys.exit("\n".join(failed))
    print(f"PASS | {len(names)} listed files | {'Git index' if args.index else 'manifest only'}")
    print("Manual review still required. No uploads made.")
    if not args.final:
        print("Phase 8 only. PDF and video not checked.")


if __name__=="__main__":
    main()
