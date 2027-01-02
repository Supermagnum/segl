# Segl test keys

These keys are published on purpose. Anyone can sign with them.

They are named `SEGL TEST KEY - DO NOT TRUST`. They must never be trusted. They must never be used as release keys or added to a release trust policy.

A test build accepts them only for containers marked `test`. A release build refuses them.

`test-policy.cbor` and `test-policy.cbor.sig` are a test policy signed with `test-a`. It allows `test-a` to sign the containers `First_Program` and `Two_Tasks`. See `docs/first-program.md`.

`keyholder/` holds two more published test keys, made and exported by GnuPG 2.4.4 with brainpoolP384r1. Their password is `segl-test-password`. Only the simulated key holder in `tools/segl-keyholder` uses them. `keyholder-a` is the allowed key and `keyholder-b` is the refused one.
