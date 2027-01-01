# SENTINEL — AI security learning lab

A small, offline portfolio lab for learning how to apply authorization and trusted-intent checks to AI-assisted tooling. Its motivation is an interest in UEM and AI security.

## Learning provenance

- `sentinel/exercise_002b.py` preserves the final code from the learner's completed guided SNT-002B Python authorization exercise. The unused argument is kept intentionally. It checks three simulated token properties.
- `sentinel/lab.py`, the tests, documentation and demo are an **assistant-assisted extension** prepared as a starting point for the planned SNT-003 exercise. They are not evidence that the learner has independently completed or mastered SNT-003.
- There is no live endpoint, customer inventory, model, credential, exploit code or connection to a real UEM service. All data is fictional. This is training material, not production authentication or a production security product.

## Run locally

Requires Python 3.10+ and no third-party dependencies.

```sh
python -m sentinel
python -m unittest discover -s tests -v
```

The demo uses an isolated mock inventory to illustrate ALLOW, DENY and REVIEW.

## Threat model and design

A language model or retrieved document can propose an action, but it does not grant authorization. The host application supplies an independently captured trusted intent: the authorized action, device and exact label (if a write was requested). The host supplies simulated verified authentication/permission flags and a separate approval decision for writes. The model's proposal is an untrusted mapping. Unexpected fields or values fail closed.

The toy policy validates the proposal, compares it with trusted intent, and requires explicit approval before a mock label change; a read is constrained to an authorized device. The mock dispatcher invokes only its own fixed operations after an ALLOW. There is no parsing of arbitrary commands, no shell execution, and no content-based claim that prompt injection has been "solved". External text does not confer authority, even when it contains imperative language.

- **401 DENY:** authentication not valid.
- **403 DENY:** permission absent, unexpected proposal, or mismatch with trusted intent.
- **404 DENY:** authorized synthetic device not present.
- **202 REVIEW:** a matching write awaits trusted approval; nothing is changed.
- **200 ALLOW:** the synthetic operation was performed.

## Limitations and next learning steps

The authentication flags deliberately simulate a trusted verifier; they are not JWT verification, signatures, or tokens. The lab assumes the host constructs TrustedIntent and supplies approval independently of the model. It does not implement session binding, one-time approval, concurrency safety, real-world policy ownership, audit retention, or cryptography. A production system would need to validate and secure those boundaries separately.

Next: the learner can extend the mock policy with expiring, single-use approvals; reason about replay risks; and write their own tests and attacker-independent defense analysis. This is a defensive training project and should not be represented as an eligible project for a particular commercial AI evaluation or coding engagement.
