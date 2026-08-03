pragma circom 2.1.3;

include "../circuits/helpers/misc.circom";
include "../circuits/helpers/strings.circom";

/**
DomainSuffixChecker

Proves that a zero-padded ASCII email ends with a given domain, without revealing
the email.

    email     "pedro@example.org" padded to maxEmailLen with zeroes
    domain    "@example.org"      padded to maxDomainLen with zeroes

The domain must begin with an anchor character, either '@' or '.'. Some anchor is
mandatory: a bare "example.org" is also a suffix of "attacker@evil-example.org", so an
unanchored match would attest to a domain the user does not belong to. Both legal
anchors sit at a label boundary, so neither admits that attack.

The two anchors express different claims, and the verifier chooses which it will
accept by choosing which domain string it expects:

    "@example.org"   exact:    matches  a@example.org
                               rejects  a@sub.example.org
    ".example.org"   subtree:  matches  a@sub.example.org, a@x.y.example.org
                               rejects  a@example.org      (no dot before it)
                               rejects  a@evil-example.org (hyphen, not a boundary)

Note that neither anchor subsumes the other, so a holder of an apex address and a
holder of a subdomain address produce different domain values. That is deliberate:
it keeps the revealed statement exact, rather than making the verifier guess which
of several policies a proof satisfied.

The subtree form carries a trust consequence worth stating: accepting ".example.org"
means trusting every subdomain administrator under example.org, since any of them can
issue an address that satisfies it. For a university that is usually intended. For
an organisation that delegates subdomains to third parties it is not, and the exact
form should be used instead.

Construction params:
    - maxEmailLen:  Maximum length of the email (must match maxKCValueLen)
    - maxDomainLen: Maximum length of the domain including the leading '@'

Inputs:
    - email[maxEmailLen], email_length
    - domain[maxDomainLen], domain_length

Cost: dominated by one SliceEfficient over maxEmailLen bytes.
*/
template DomainSuffixChecker(maxEmailLen, maxDomainLen) {
    assert(maxDomainLen > 1);
    assert(maxDomainLen <= maxEmailLen);

    signal input email[maxEmailLen];
    signal input email_length;
    signal input domain[maxDomainLen];
    signal input domain_length;

    // domain_length in [2, maxDomainLen]: at least '@' plus one character.
    RangeCheck(numBits(maxDomainLen), maxDomainLen)(domain_length);
    signal domain_len_ok <== GreaterEqThan(numBits(maxDomainLen))([domain_length, 2]);
    domain_len_ok === 1;

    // email_length in [1, maxEmailLen].
    RangeCheck(numBits(maxEmailLen), maxEmailLen)(email_length);

    // The domain must fit inside the email, and cannot be the whole of it:
    // there has to be a local part before the '@'.
    signal fits <== GreaterThan(numBits(maxEmailLen))([email_length, domain_length]);
    fits === 1;

    // The anchor pins the match to a label boundary: '@' (64) for an exact
    // domain, '.' (46) for any subdomain of it. Anything else — a letter, a
    // hyphen — would let "evil-example.org" satisfy a claim about "example.org".
    (domain[0] - 64) * (domain[0] - 46) === 0;

    // Extract the trailing domain_length bytes of the email. SliceEfficient
    // zero-fills beyond `length`, and `domain` is likewise zero-padded, so a
    // direct comparison also forces the prover to zero-pad `domain` honestly.
    signal suffix[maxDomainLen] <== SliceEfficient(maxEmailLen, maxDomainLen)(
        email, email_length - domain_length, domain_length
    );

    for (var i = 0; i < maxDomainLen; i++) {
        suffix[i] === domain[i];
    }
}

/**
EmailClaimNameChecker

Forces the key claim name to be exactly "email".

The domain predicate is meaningless unless we know which claim it was applied
to: zkLogin extracts a single key claim, and if that claim were "sub" then
`kc_value` would hold a subject identifier that the suffix check could match by
coincidence or by construction. Pinning the name to "email" also means the
circuit's existing EmailVerifiedChecker is in force, so the address is bound to
an address the provider has actually verified.

`name` is the quote-stripped claim name, zero-padded to maxKCNameLen.
*/
template EmailClaimNameChecker(maxKCNameLen) {
    assert(maxKCNameLen >= 5);

    signal input name[maxKCNameLen];
    signal input name_length; // without quotes

    name_length === 5;

    var expected[5] = [101, 109, 97, 105, 108]; // "email"
    for (var i = 0; i < 5; i++) {
        name[i] === expected[i];
    }
    // Everything past the name must be zero padding, so a longer claim name
    // cannot be smuggled through with "email" as a prefix.
    for (var i = 5; i < maxKCNameLen; i++) {
        name[i] === 0;
    }
}
