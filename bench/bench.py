#!/usr/bin/env python3
"""
Benchmark harness for zkLogin proof generation across prover backends.

Measures, per (stage, backend): wall-clock time and peak RSS of the child
process, over N repetitions, reporting mean and sample standard deviation.

Baseline for comparison is Table 3 of the zkLogin paper (CCS 2024), measured on
a GCP n2d-standard-16 (16 vCPU, 64 GB):
    witness generation   550.05 +/- 22.42 ms
    proof generation     2.10  +/- 0.15  s
    end-to-end proof     2.78  +/- 0.25  s
    verification         2.04 ms (Apple M1 Pro)
    peak RAM             1.19 GB

Usage:
    python3 bench/bench.py --reps 5 --out bench/results/run.json
"""

import argparse
import json
import os
import platform
import resource
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_once(cmd: list[str], env: dict | None = None) -> dict:
    """Run cmd, returning wall time (s) and that child's exact peak RSS (KB).

    os.wait4 returns the rusage of the specific child we waited on, so
    ru_maxrss is that process's own high-water mark -- unlike
    getrusage(RUSAGE_CHILDREN), which is a running maximum over every child the
    process has ever reaped and therefore cannot attribute memory to one run.

    Peak RSS is a headline measurement here, not a footnote: the zkLogin paper
    attributes browser failures to "crashes or long delays", and a WASM32 module
    cannot address more than 4 GB. Whether a backend's working set crosses that
    line decides whether browser proving is slow or outright impossible.
    """
    proc = subprocess.Popen(
        cmd,
        cwd=ROOT,
        env={**os.environ, **(env or {})},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    t0 = time.perf_counter()
    _, status, usage = os.wait4(proc.pid, 0)
    wall = time.perf_counter() - t0
    stderr = proc.stderr.read() if proc.stderr else b""
    proc.stderr and proc.stderr.close()
    proc.returncode = os.waitstatus_to_exitcode(status)
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"{stderr.decode(errors='replace')[-2000:]}"
        )
    return {"wall_s": wall, "peak_rss_kb": usage.ru_maxrss}


# A WASM32 module addresses at most 4 GiB. Any backend whose working set exceeds
# this cannot run in a browser at all, regardless of how long the user waits.
WASM32_LIMIT_MB = 4096


def summarise(samples: list[dict]) -> dict:
    walls = [s["wall_s"] for s in samples]
    peak_mb = max(s["peak_rss_kb"] for s in samples) / 1024.0
    out = {
        "n": len(walls),
        "mean_s": statistics.fmean(walls),
        "min_s": min(walls),
        "max_s": max(walls),
        "peak_rss_mb": peak_mb,
        "exceeds_wasm32_limit": peak_mb > WASM32_LIMIT_MB,
    }
    out["stdev_s"] = statistics.stdev(walls) if len(walls) > 1 else 0.0
    return out


def host_info() -> dict:
    info = {
        "platform": platform.platform(),
        "processor": platform.processor() or platform.machine(),
        "logical_cpus": os.cpu_count(),
        "python": platform.python_version(),
    }
    try:
        model = [
            l.split(":", 1)[1].strip()
            for l in Path("/proc/cpuinfo").read_text().splitlines()
            if l.startswith("model name")
        ]
        if model:
            info["cpu_model"] = model[0]
    except OSError:
        pass
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                info["mem_total_gb"] = round(int(line.split()[1]) / 1024 / 1024, 2)
                break
    except OSError:
        pass
    for tool, cmd in (
        ("circom", ["circom", "--version"]),
        ("node", ["node", "--version"]),
    ):
        try:
            info[tool] = subprocess.run(
                cmd, capture_output=True, text=True
            ).stdout.strip()
        except OSError:
            pass
    return info


def build_stages(args) -> list[dict]:
    """Define the measurement matrix."""
    b = args.build
    c = args.circuit
    stages = [
        {
            "stage": "witness",
            "backend": "snarkjs-wasm",
            "cmd": [
                "node",
                f"{b}/{c}_js/generate_witness.js",
                f"{b}/{c}_js/{c}.wasm",
                args.input,
                f"{b}/witness.wtns",
            ],
        },
        {
            "stage": "prove",
            "backend": "snarkjs-node",
            "cmd": [
                "npx", "snarkjs", "groth16", "prove",
                args.zkey, f"{b}/witness.wtns",
                f"{b}/proof_snarkjs.json", f"{b}/public_snarkjs.json",
            ],
            "env": {"NODE_OPTIONS": "--max-old-space-size=13000"},
        },
        {
            "stage": "verify",
            "backend": "snarkjs-node",
            "cmd": [
                "npx", "snarkjs", "groth16", "verify",
                args.vkey, f"{b}/public_snarkjs.json", f"{b}/proof_snarkjs.json",
            ],
        },
    ]
    if args.rapidsnark and Path(args.rapidsnark).exists():
        stages.insert(
            2,
            {
                "stage": "prove",
                "backend": "rapidsnark-native",
                "cmd": [
                    args.rapidsnark,
                    args.zkey, f"{b}/witness.wtns",
                    f"{b}/proof_rapidsnark.json", f"{b}/public_rapidsnark.json",
                ],
            },
        )
    if args.cpp_witness and Path(args.cpp_witness).exists():
        stages.insert(
            1,
            {
                "stage": "witness",
                "backend": "circom-cpp",
                "cmd": [args.cpp_witness, args.input, f"{b}/witness_cpp.wtns"],
            },
        )
    return stages


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--reps", type=int, default=5)
    p.add_argument("--build", default="build")
    p.add_argument("--circuit", default="zkLogin", help="basename of the compiled circuit")
    p.add_argument("--input", default="inputs/sample-jwt.json")
    p.add_argument("--zkey", default="build/zkLogin_0000.zkey")
    p.add_argument("--vkey", default="build/verification_key.json")
    p.add_argument("--rapidsnark", default="")
    p.add_argument("--cpp-witness", default="")
    p.add_argument("--label", default="default")
    p.add_argument("--out", default="bench/results/run.json")
    args = p.parse_args()

    stages = build_stages(args)
    results = []
    for spec in stages:
        name = f"{spec['stage']}/{spec['backend']}"
        print(f"--- {name} ({args.reps} reps)", flush=True)
        try:
            # One untimed warm-up so page cache / JIT effects do not skew rep 1.
            run_once(spec["cmd"], spec.get("env"))
            samples = [run_once(spec["cmd"], spec.get("env")) for _ in range(args.reps)]
        except RuntimeError as exc:
            print(f"    SKIPPED: {exc}", file=sys.stderr)
            results.append(
                {"stage": spec["stage"], "backend": spec["backend"], "error": str(exc)}
            )
            continue
        summary = summarise(samples)
        results.append(
            {
                "stage": spec["stage"],
                "backend": spec["backend"],
                "cmd": spec["cmd"],
                **summary,
            }
        )
        print(
            f"    mean={summary['mean_s']:.3f}s "
            f"sd={summary['stdev_s']:.3f} "
            f"min={summary['min_s']:.3f} max={summary['max_s']:.3f}",
            flush=True,
        )

    artefacts = {}
    for f in ("proof_snarkjs.json", "proof_rapidsnark.json", "public_snarkjs.json"):
        path = ROOT / args.build / f
        if path.exists():
            artefacts[f] = path.stat().st_size

    out = {
        "label": args.label,
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": host_info(),
        "reps": args.reps,
        "artefact_bytes": artefacts,
        "results": results,
    }
    out_path = ROOT / args.out
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2) + "\n")
    print(f"\nwrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
