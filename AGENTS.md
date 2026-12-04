# identity: agent primer

A Rust crate with the typed identity of hosts, agents and the owner, shared by Maestro and the change plane.
It is serde only: no keys, no signatures and no permission table. The wire contract is recorded in
`docs/adr/0001-identity-wire-contract.md`.

This file stands alone. Codex and Antigravity load no primer from the folders above this
repository, so nothing here relies on one. `CLAUDE.md` holds `@AGENTS.md`: edit this file only.

## Before a change

- Run `bash scripts/ci.sh` before a commit: it generates the bindings and runs fmt, clippy, the tests and the mutation run. The tests call `python3` (with `jsonschema`) and `bun`, so both must be installed.
- CI also runs `bash scripts/acceptance/identity.sh --goldens --mutants --selftest`.
- Branch off `main` before the first edit. A change lands through a pull request on `broomva/identity`; do not push to `main`.

## What the files here do not say

- The files under `bindings/` are generated from `schema/identity.v1.json` by `scripts/generate_bindings.py`. Change the schema or the templates under `scripts/binding_templates/`, then regenerate; do not edit a binding by hand.
- The wire version is 1, and `README.md` tells consumers to depend on a tag. A change to the wire format (a renamed key, a new required field, a different rejection) is a new version and needs the ADR updated in the same pull request.

## Boundaries

- This repository is public. Keep credentials, client or personal data, and text from a private repository out of its files, commit messages and pull requests.
- Owner: Broomva. Work is tracked as a ticket in the Broomva team in Linear; name the ticket in the branch and in the pull request.
