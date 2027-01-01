# Proposal: test signing while algorithms are proposed

**Status:** Waiting for the owner's decision

This proposal is not part of the specification. The specification is unchanged on this point. Decision 1 says not to change the specification until the owner decides.

Changes to sections 9 to 12 need approval from two maintainers (`Z3`).

## Problem

Section 11.2 says `segl` refuses to use any algorithm that is not `active`. Section 11.3 says every starting entry is `proposed`. Two human maintainers must confirm K1 to K3 before an entry can become `active`. Until then, build step 1 cannot sign or verify a container with the current rules.

The review rule stays as written. This proposal does not set any algorithm to `active`. It does not say that any review has been opened or confirmed.

## Proposed design

Add a separate test build of the container tools. Call it a test build in the documentation. Do not ship it as the release loader.

A test build:

- Accepts an algorithm whose registry status is `proposed`, and only then.
- Accepts only published test keys. A test key is a public key whose fingerprint is listed in a published test-key file. The matching private key is a test secret, not a release secret.
- Marks every container it signs as a test container.
- Cannot produce a release container.
- Cannot accept a release container as valid for release use.

A normal loader:

- Refuses every test container.
- Still refuses any algorithm that is not `active`.
- Still applies the trust policy, rollback checks and all other rules in sections 9 to 11.

A release build of `segl sign`, `segl verify` and the loader keeps the current rule: refuse any algorithm that is not `active`.

## How a test container is marked

The proposal needs one visible mark that a normal loader already rejects, or a new mark that a normal loader is required to reject.

Two designs are possible:

1. Set a new header flag, and require every current loader to reject an unknown flag (`B4`). A normal loader already rejects an unknown flag. A test loader would accept that one flag and then apply the test-key rules.
2. Add a manifest field such as `"purpose": "test"`. A normal loader already rejects an unknown key (`N1`). A test loader would require that field.

The owner should pick one mark. Until then, neither change is applied.

## Published test keys

The test-key file would list fingerprints only. It would not contain private keys, PINs or recovery keys.

A test build would refuse a signature unless every counted key is in that file.

A normal loader would ignore the test-key file. A test key would not satisfy a release trust policy unless the device owner added it, which this proposal does not allow for a normal loader.

## Risks

- A test container could be copied onto a device. A normal loader must refuse it. If a device runs a test loader by mistake, `proposed` algorithms and test keys would be accepted.
- A test flag or field could be stripped and the container resigned. Resignation still needs a key. A normal loader would then treat it as a release container only if a release policy accepts that key and the algorithm is `active`.
- People could treat a passing test verify as proof that an algorithm is approved. The tools must say that a test result is not a release result.
- Test private keys are secrets for the test suite. They must not be release keys. This proposal does not ask anyone to publish a private key in the specification.
- If the mark is only a convention, two implementations could disagree. The mark and the refusal rule must be exact.

## Alternatives

1. Wait until two maintainers set the needed algorithms to `active`. Build step 1 stays blocked until then. This keeps the current specification.
2. Allow a normal loader to verify `proposed` algorithms. This weakens section 11.2. It is not recommended.
3. Use unsigned containers for step 1 tests. Signing and `L-SIG` would stay untested. This does not meet the step 1 done condition.
4. Keep signing outside `segl`, with GnuPG, and teach only the test verify tool to accept `proposed` algorithms. A normal loader would still refuse those containers if they are marked as tests. Release signing would stay blocked until algorithms are `active`.

## Specification changes this proposal would need

These changes are not applied.

1. Section 11.2: keep "`segl` refuses to use any algorithm that isn't `active`" for a release build. Add a separate rule for a test build.
2. Section 9.1 or 9.3: add the chosen test mark. A normal loader must refuse that mark.
3. Section 10.3: a normal loader refuses a test container at the step that reads the mark.
4. Section 14.5: name the test build, and say that it cannot write or accept a release container.
5. Section 16.4: add tests that a normal loader refuses a test container, and that a test build refuses a key that is not a published test key.
6. Section 17: say that step 1 may use the test build only after this proposal is accepted.

Error codes can reuse `L-HEADER`, `L-MANIFEST`, `L-SIG` or `L-POLICY`, or a new code can be added. The owner should pick the code with the mark.

## What stays unchanged if this proposal is refused

- Every registry status stays `proposed` until two maintainers confirm K1 to K3.
- A release loader refuses a non-`active` algorithm.
- Build step 1 cannot finish signing and verification under the current rules.
