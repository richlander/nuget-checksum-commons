# Pinned signer keys

The keys in `keys/test/` are disposable test keys generated for this proof of
concept. They are **not authoritative publisher keys** and must not be used to
establish trust in a production commons. `commons verify` checks signatures
against these pinned public keys to exercise detached signature handling.

Private test keys are local-only under `.private/keys/`, which is ignored by
Git. They must never be committed or reused as production keys.
