"""HPQ-Crypto benchmark. Run as python -m experiments.phase5."""
import argparse
import csv
import io
import json
import os
import platform
import random
import statistics as stats
from collections import defaultdict
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path
from time import perf_counter_ns
from uuid import uuid4
from zipfile import ZipFile

from experiments.mlkem_parameters import backend
from src.envelope import encrypt_bytes, decrypt_bytes
from src.key_establishment import establish_sender, establish_receiver
from src.protocol_header import Suite, header_size
from src.recipient_keys import RecipientKeys

SIZES = [1024, 100*1024, 2**20, 10*2**20, 50*2**20]
LEVELS = [512, 768, 1024]
FIELDS = "suite case expected observed output_state verdict".split()


def audit(path: Path) -> tuple[str, str]:
    """Compare the complete matrix to an independent list of expected outcomes."""
    negative = ("magic version suite_id recipient_id salt key_material nonce ciphertext "
                "tag truncated appended empty_package wrong_recipient wrong_policy").split()
    rules = {case: ("REJECTED", "ABSENT") for case in negative}
    rules.update(valid=("ACCEPTED", "EXACT"), existing_output=("EXISTS", "PRESERVED"))
    needed = {(s.name, case) for s in Suite for case in rules}
    content = path.read_text(encoding="utf-8-sig")
    reader = csv.DictReader(io.StringIO(content))
    if reader.fieldnames != FIELDS:
        raise ValueError("Unexpected Phase 4 columns")
    for i, r in enumerate(reader, 2):
        pair = r["suite"], r["case"]
        if pair not in needed or None in r:
            raise ValueError(f"Duplicate or unknown Phase 4 record at line {i}")
        needed.remove(pair)
        expected, state = rules[pair[1]]
        if [r[k] for k in FIELDS[2:]] != [expected, expected, state, "PASS"]:
            raise ValueError(f"Phase 4 discrepancy at line {i}: {pair}")
    if needed:
        raise ValueError(f"Missing Phase 4 records: {len(needed)}")
    return "80/80 PASS (5 exact, 70 rejected/absent, 5 preserved)", content


def timed(fn, *args, **kwargs):
    start = perf_counter_ns()
    result = fn(*args, **kwargs)
    return result, perf_counter_ns() - start


def measure(quick: bool) -> list[dict]:
    """Randomize within each round. Warmups and verification are excluded."""
    rounds, warm, files, fw = (5, 1, 3, 1) if quick else (1000, 30, 30, 3)
    rows = []
    rng = random.Random(202612)
    def add(group, name, size, i, extra, **metrics):
        if i >= 0:
            for op, ns in metrics.items():
                rows.append(dict(group=group, mode=name, input_bytes=size, trial=i+1,
                                 operation=op, elapsed_ns=ns, extra_bytes=extra))
    for i in range(-warm, rounds):
        for s in rng.sample(list(Suite), len(Suite)):
            k, gen = timed(RecipientKeys.generate, s)
            p = k.public_bundle()
            a, tx = timed(establish_sender, p.to_bytes(), expected=s, trusted_id=p.key_id)
            b, rx = timed(establish_receiver, k, a.header, expected=s)
            if a.file_key != b:
                raise RuntimeError("File keys differ")
            add("keys", s.name, 0, i, "", generate=gen, sender=tx, receiver=rx)
        for level in rng.sample(LEVELS, 3):
            kem = backend(level)
            (pk, sk), gen = timed(kem.keygen)
            (ct, ss), enc = timed(kem.encaps, pk)
            recovered, dec = timed(kem.decaps, sk, ct)
            if ss != recovered:
                raise RuntimeError("KEM mismatch")
            add("E06", str(level), 0, i, "", keygen=gen, encaps=enc, decaps=dec)
    print("Key and E06 trials complete", flush=True)
    keys = {s: RecipientKeys.generate(s) for s in Suite}
    for size in (SIZES[:3] if quick else SIZES):
        data = os.urandom(size)
        for i in range(-fw, files):
            for s in rng.sample(list(Suite), len(Suite)):
                k = keys[s]
                p = k.public_bundle()
                raw, enc = timed(encrypt_bytes, data, p.to_bytes(), expected=s, trusted_id=p.key_id)
                restored, dec = timed(decrypt_bytes, raw, k, expected=s)
                extra = len(raw)-size
                if restored != data or extra != header_size(s)+28:
                    raise RuntimeError("Envelope mismatch")
                add("payload", s.name, size, i, extra, encrypt=enc, decrypt=dec)
                del raw, restored
        print(f"{size:,} bytes complete", flush=True)
    return rows


def summarize(rows: list[dict]) -> list[dict]:
    groups = defaultdict(list)
    for r in rows:
        groups[tuple(r[k] for k in ("group","mode","operation","input_bytes","extra_bytes"))].append(r["elapsed_ns"]/1000)
    result = []
    for (g,m,op,n,extra), times in sorted(groups.items()):
        result.append(dict(group=g, mode=m, operation=op, input_bytes=n, count=len(times),
                           mean_us=stats.mean(times), median_us=stats.median(times),
                           sd_us=stats.stdev(times), p95_us=stats.quantiles(times,n=100,method="inclusive")[94],
                           extra_bytes=extra, overhead_pct=100*extra/n if n else ""))
    return result


def plot(summary: list[dict], out: Path, quick: bool) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    labels = [s.name for s in Suite]
    colors = ["#586477","#007b83","#cc5723","#6597ca","#713c93"]
    sizes = sorted({r["input_bytes"] for r in summary if r["group"]=="payload"})
    def finish(fig, name):
        if quick:
            fig.suptitle("QUICK CHECK ONLY")
        fig.tight_layout()
        fig.savefig(out / (name+".png"), dpi=200)
        plt.close(fig)
    for group, names, ops in [("keys",labels,["generate","sender","receiver"]),
                               ("E06",list(map(str,LEVELS)),["keygen","encaps","decaps"])]:
        fig, ax = plt.subplots(figsize=(9,4.5))
        for j,op in enumerate(ops):
            d = {r["mode"]:r["median_us"] for r in summary if r["group"]==group and r["operation"]==op}
            ax.bar([i+(j-1)*.24 for i in range(len(names))],[d[k] for k in names],.24,
                   color=colors[j],label=op.capitalize())
        ax.set_xticks(range(len(names)),names)
        ax.set_ylabel("Median time (µs)")
        ax.set_title("Recipient and file-key operations" if group=="keys" else "ML-KEM parameter sets (pqcrypto)")
        ax.legend(ncol=3,loc="upper center",bbox_to_anchor=(.5,-.1))
        finish(fig,group)
    fig, axes = plt.subplots(1,2,figsize=(11,5))
    for ax,op in zip(axes,["encrypt","decrypt"]):
        for name,c in zip(labels,colors):
            d = {r["input_bytes"]:r["median_us"]/1000 for r in summary
                 if r["mode"]==name and r["operation"]==op}
            ax.plot(range(len(sizes)),[d[n] for n in sizes],"o-",color=c,label=name)
        ax.set_xticks(range(len(sizes)),["1 KiB","100 KiB","1 MiB","10 MiB","50 MiB"][:len(sizes)])
        ax.set_yscale("log")
        ax.set_title(op.capitalize()+" in memory")
        ax.set_ylabel("Median time (ms, log scale)")
        ax.grid(axis="y",alpha=.25)
    axes[0].legend(fontsize=8)
    finish(fig,"latency")
    fig, ax = plt.subplots(figsize=(9,4))
    d = {r["mode"]:r["extra_bytes"] for r in summary if r["group"]=="payload"}
    ax.bar_label(ax.barh(labels,[d[k] for k in labels],color=colors),padding=4)
    ax.set_xlim(0,max(d.values())*1.15)
    ax.set_xlabel("Extra bytes per package")
    ax.set_title("Measured envelope overhead excluding key distribution")
    finish(fig,"overhead")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick",action="store_true")
    parser.add_argument("--phase4",type=Path)
    args = parser.parse_args()
    mode = "quick" if args.quick else "full"
    dest = Path("results") / ("phase5_"+mode+"_"+uuid4().hex[:8])
    dest.mkdir(parents=True)
    status = "NOT CHECKED"
    if args.phase4:
        status, content = audit(args.phase4)
        (dest/"phase4.csv").write_text(content,encoding="utf-8")
        print("Phase 4:",status)
    meta = dict(mode=mode, phase4=status, started_utc=datetime.now(timezone.utc).isoformat(),
                python=platform.python_version(), platform=platform.platform(), cpu=platform.processor(),
                logical_cpus=os.cpu_count(), versions={k:version(k) for k in ("cryptography","pqcrypto","matplotlib")})
    rows = measure(args.quick)
    summary = summarize(rows)
    for name,records in [("raw",rows),("summary",summary)]:
        with (dest/(name+".csv")).open("w",newline="",encoding="utf-8") as f:
            writer = csv.DictWriter(f,fieldnames=list(records[0]))
            writer.writeheader()
            writer.writerows(records)
    meta.update(rows=len(rows),groups=len(summary))
    (dest/"run.json").write_text(json.dumps(meta,indent=2),encoding="utf-8")
    plot(summary,dest,args.quick)
    with ZipFile(dest.with_suffix(".zip"),"x",8) as z:
        for p in dest.iterdir():
            z.write(p,p.name)
    print(f"{len(rows)} observations, {len(summary)} groups | {dest}.zip")


if __name__ == "__main__":
    main()
