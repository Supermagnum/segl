# Segl test keys

These keys are published on purpose. Anyone can sign with them.

They are named `SEGL TEST KEY - DO NOT TRUST`. They must never be trusted. They must never be used as release keys or added to a release trust policy.

A test build accepts them only for containers marked `test`. A release build refuses them.

`test-a` and `test-b` are key pairs for container format 2:

- `.pair` holds both public keys (`L13`). Use it as `--root-key`.
- `.pub.asc` and `.sec.asc` are the OpenPGP key for ECDSA on brainpoolP512r1, made by GnuPG 2.4.4.
- `.xmss` is the XMSS-SHAKE256_16_256 private key in Botan's raw form.
- `test-keys.toml` lists the key identifiers (`K26`) and the first XMSS number the signer may use. Lower numbers belong to the stored signatures in `tests/containers/`.

`test-policy.cbor` and `test-policy.cbor.sig` are a test policy signed with `test-a`. It allows `test-a` to sign the containers `First_Program`, `Two_Tasks`, `Notes` and `Locked_Notes`, and `test-b` to sign the library `Text_Tools`. See `docs/first-program.md`.

`keyholder/` holds two more published test keys, made and exported by GnuPG 2.4.4 with brainpoolP384r1. Their password is `segl-test-password`. Only the simulated key holder in `tools/segl-keyholder` uses them. `keyholder-a` is the allowed key and `keyholder-b` is the refused one.
