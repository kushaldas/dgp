# ADR 0022: One password evaluator for guidance and enrollment

Status: accepted.

Use the existing mandatory account-aware strength estimator, breach list and
credential-specific length floors for advisory previews as well as mutations.
Previews require a live credential edit capability, respect source ownership,
carry no enrollment authority and never persist password inputs or estimates.
The server bounds estimation to at most 128 characters and limits previews to
30 per account per minute, including across replacement edits. Password changes
still repeat the mandatory evaluator independently of preview results.

The simple white portal displays debounced, accessible advice alongside new,
replacement and machine-password fields. Sequence, capability and current-input
checks discard stale responses. The CLI uses a private prompt. Responses contain
only fixed policy metadata and the estimator's descriptive advice, never matched
password fragments or guess details.

Container tests cover weak/strong/breached passwords, inherited floors, unchanged
staging state, quota and expiry, source restrictions, browser feedback and the
interactive CLI. Existing password enrollment, replacement and Unix tests cover
continued enforcement after the shared evaluator refactor.
