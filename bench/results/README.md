# Raw measurements

Emitted by `bench/bench.py`; rendered into tables by `bench/summarise.py`. Each
file records the host, the exact commands run, and per-stage mean/stdev/peak-RSS.

| file | what it is |
| --- | --- |
| `base-circuit.json` | Base circuit, all four backends, with peak RSS. The headline table in the report. |
| `paired-base.json` | Base circuit again, run immediately before `paired-extension.json`. |
| `paired-extension.json` | Domain-bound circuit, run immediately after `paired-base.json`. |

## Why there are two base-circuit runs

The extension delta is small enough (+0.17% constraints) that comparing it
against a run taken earlier in the session measures the machine, not the circuit.
Our first attempt did exactly that and reported +5.6% proving time — drift, not
cost.

`paired-base` and `paired-extension` are consecutive runs, and their delta is the
one quoted in the report. That pairing also exposes the noise floor: it shows
+2.7% on proving but **−2.9% on verification**, and a strictly larger circuit
cannot verify faster, so ±3% is the resolution limit here and the true extension
cost is below it.

`base-circuit.json` is kept separately because it is the run that carries the
`circom-cpp` witness backend and the per-process peak-RSS figures used in the
memory argument.
