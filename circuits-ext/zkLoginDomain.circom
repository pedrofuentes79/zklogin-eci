pragma circom 2.1.3;

include "zkLoginDomainMain.circom";

// Production zkLogin parameters, unchanged, plus maxDomainLen = 32.
// 32 bytes covers "@" plus a 31-character domain, which fits every academic and
// corporate domain we are aware of; the cost is linear and small either way.
component main {
    public [all_inputs_hash]
} = zkLoginDomain(248, 64 * 25, 32, 115, 126, 145, 6, 165, 32);
