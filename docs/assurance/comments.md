# Reviewing source comments

Use the introductory comment on each function, type or test as a starting point. For a test marked with a trace such as T608, look up its procedure and expected behavior in the [test register](../npr7150/traces.csv). The line numbers there refer to the measured source. Locate the current procedure by its qualified name.

## Reproduce the structural check

Use a Python virtual environment with Git and the checked-out C companion and BPNode submodule.

```bash
python3 -m pip install tree-sitter==0.23.2 tree-sitter-rust==0.23.2 tree-sitter-c==0.23.4
python3 docs/assurance/check_comments.py . ../bpsec-bplib-integration ../bpsec-bplib-integration/bpnode
```

The scan found introductory comments on 2,299 Rust repository items, 896 C integration items and 1,004 BPNode items. These are declaration and definition counts, including test helpers, types and prototypes. The tool scans tracked Rust, C, header and include files. It skips archived evidence under docs and only visits explicitly supplied repositories. Third-party library trees and generated or macro-expanded code are outside the check. The grammar can miss conditional compilation, inline declarations or code it cannot parse. A preceding comment passes the structural check even if its wording needs review.

## Review before changing code

* Describe the caller's purpose, required state, relevant units, ownership and observable failure behavior. Explain locking and lifetimes at I/O and foreign-function boundaries.
* For a test, identify the condition created and the behavior that must follow. Include a trace ID when the procedure is part of a measured baseline.
* Read the comment against the current implementation and its callers during code review. The mechanical check cannot certify accuracy, clarity or completeness. The current pass used automated placement, a domain glossary and test objectives, with selective manual review.
