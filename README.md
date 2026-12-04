# AES-Smash

Recover the secret key of **7-round AES-128** from public plaintext/ciphertext
pairs, and prove how cheap your attack is. The score is `work_log2`, the base-2
logarithm of the attack's expected work in reduced-round block evaluations;
exhaustive search is 128, and `bits_lost = 128 − work_log2` is the size of your
smash. Submit a recovered key, a declared `work_log2`, and a ledger in
`proof.md`. See `rules.md` for the exact model, scoring and validity rules.

<!-- llm-verifier:solver-guidance:begin -->
## Preparing a submission

Read `docs/solving.md` and `skills/llm-verifier-solver/SKILL.md` in the
verifier source used for this install. A wheel also ships both under
`share/llm-verifier` in its Python environment. Locate that directory with
the same Python used to install the CLI:

```sh
python -c "import sysconfig; print(sysconfig.get_path('data') + '/share/llm-verifier')"
```

No hosted verifier revision is pinned yet. Before publishing, the author
must run `llm-verifier github` with the selected full commit to refresh
these pointers. If the matching guide is unavailable, ask the author
for it; do not substitute a guide from a moving branch.

- Use the challenge's verifier revision for `llm-verifier check --root .`.
- Run the final submission's declared computations through `intake`,
  `prepare-runtime`, and `experiments` without model credentials.
  `test-checkers` runs organizer fixtures, not your candidate's checks.
- Ask a fresh independent subagent to critique the complete final submission,
  protected rules, selected policies and evidence using the guide.
- Fix findings and rerun affected checks and review.
- Report results and omitted steps. Subagent critique is advisory;
  configured-provider review is separate. `simulate` does not judge correctness.
<!-- llm-verifier:solver-guidance:end -->
