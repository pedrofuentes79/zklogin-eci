# circuits-ext — our extension

Nothing in `../circuits/` is ours. It is Mysten Labs' zkLogin circuit, vendored
unmodified; see [`../ATTRIBUTIONS.md`](../ATTRIBUTIONS.md).

Everything that makes the domain-bound variant is here:

| file | authorship |
| --- | --- |
| `domain.circom` | **ours.** `DomainSuffixChecker` and `EmailClaimNameChecker`. |
| `zkLoginDomain.circom` | **ours.** Instantiation at production parameters (8 lines). |
| `zkLoginDomainMain.circom` | **derived.** A copy of `../circuits/zkLoginMain.circom` with our extension applied. |
| `domain-extension.patch` | the exact delta of that copy, `+64 / −5` lines. |

## Reading the derived file

`zkLoginDomainMain.circom` is the only hybrid. Rather than ask a reviewer to diff
400 lines of twice-audited third-party code by eye, the whole delta is committed
as `domain-extension.patch`. Read that, not the file.

`scripts/check-ext-diff.sh` regenerates the patch and fails if it has drifted, so
the vendored logic cannot be changed without it showing up. Run it in CI:

```bash
bash scripts/check-ext-diff.sh            # verify
bash scripts/check-ext-diff.sh --update   # after an intentional change
```

Composition would have been cleaner than copying, but the upstream `zkLogin`
template exposes `kc_name` and `kc_value` as internal signals rather than
outputs, so there is nothing to wrap.

## What the extension does

Three constraints' worth of idea:

1. **Pin the claim.** `kc_name` must be exactly `"email"`. Otherwise the suffix
   predicate might be applied to `sub`, where it would mean nothing. Pinning it
   also puts the circuit's existing `email_verified` check in force.
2. **Anchor the suffix.** The domain starts with `@` (exact domain) or `.` (any
   subdomain). Unanchored, `uba.ar` is also a suffix of `attacker@evil-uba.ar`.
3. **Bind the claim.** `domain_F` is folded into `all_inputs_hash`, the circuit's
   only public signal. Without this the domain would be unauthenticated and a
   proof for `@gmail.com` could be re-presented as `@uba.ar` — every other check
   here would still pass and the scheme would be worthless.

Cost: **+1,889 constraints (+0.17%)** over the 1,113,402-constraint base.
