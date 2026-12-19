# Live Guard benchmark history

This archive records earlier engineering checkpoints. See the [release notes](../CHANGELOG.md) for shipped changes and the [release policy](../datasets/BLIND.md#current-release-policy) for current requirements.

## 2.0 development

Windows CPython 3.14.10. Timings follow the 1.6 methodology below. See [external evaluation](../datasets/README.md) for label definitions.

| Phase | Tests | Fixture alerts | Editor ms | Five files ms | Change |
| --- | ---: | ---: | ---: | ---: | --- |
| 1 | 302 | 39 | 1.05 | 8.96 | Freeze 76 external labels and enforce per-case regression checks in CI. |
| 2 | 314 | 39 | 0.79 | 6.16 | Add control-flow graphs and fixed-point loop analysis to the 2.0.0 candidate. |
| 3 | 366 | 39 | 0.84 | 6.49 | Trace indirect inputs through typed receivers, unpacking and comprehensions. Check paired validation verdicts. |
| 4 | 380 | 39 | 0.90 | 7.22 | Require repeatable request paths for loop alerts, bound graph construction and harden local POST handling. |
| 5 | 386 | 39 | 0.86 | 6.54 | Freeze masked project observations and reserve five groups for confirmation. |
| 6 | 445 | 39 | 0.93 | 7.40 | Follow mutable aliases, per-field updates, copies and object effects across calls and returns. |
| 7 | 447 | 39 | 0.91 | 6.97 | Record the blind confirmation and hold release after three additional Pysa misses. |
| 8 | 461 | 39 | 0.94 | 7.03 | Track shared class state, generated records, method binding, default and variadic arguments. Retain the release hold. |
| 9 | 481 | 39 | 1.97 | 9.20 | Restore constructor recall through local initialization, allocation and parent delegation. |
| 10 | 495 | 39 | 1.16 | 8.69 | Resolve inherited members, multiple receiver paths and stored Python methods. |
| 11 | 537 | 39 | 1.20 | 8.59 | Track property writes, list slices, mapping overlays and optional keys across aliases. |
| 12 | 545 | 39 | 1.16 | 8.71 | Freeze six new Pysa groups, verify prediction hashes and audit origin positions separately from scoring. |
| 13 | 555 | 39 | 0.95 | 7.31 | Preserve call and augmented-assignment order and check 300 generated list-edit sequences. |
| 14 | 567 | 39 | 0.96 | 7.28 | Reconstruct Pysa issue paths and record separate evidence for all 31 direct-position disagreements. |
| 15 | 584 | 39 | 0.95 | 7.36 | Preserve sequence and comprehension fields, separate type metadata and enforce per-observation regression checks. |
| 16 | 620 | 39 | 1.00 | 7.25 | Separate dictionary keys from values, retain live views and verify both endpoints of new disagreements. |
| 17 | 625 | 39 | 0.96 | 7.20 | Pin PyCG call graphs and Joern literal-flow assertions, and reserve 18 additional programs. |
| 18 | 650 | 39 | 0.94 | 7.18 | Bound opaque writes by closed slot layouts and follow runtime constructors and simple default instances. |
| 19 | 689 | 39 | 1.07 | 7.99 | Follow alternative field names, namespace mutations and callback binding. Lock the development labels in CI. |
| 20 | 692 | 39 | 1.53 | 9.76 | Preserve both reserved results, flag one additional call edge and test 456 interactions between construction and mutation. |
| 21 | 704 | 39 | 1.27 | 11.81 | Model ordinary dictionary unions and restore precision on the reviewed graph cases. |
| 22 | 724 | 39 | 1.24 | 8.76 | Reject demonstrably incompatible callback alternatives and retain conservative behavior for unknown signatures. |
| 23 | 725 | 39 | 1.04 | 8.04 | Confirm additional call graphs and preserve the separate inspected case in the audit. |
| 24 | 766 | 39 | 1.01 | 7.43 | Follow implicit calls for text conversion, iteration, comparisons, membership and dictionary keys. |
| 25 | 786 | 39 | 1.00 | 7.92 | Resolve nested callbacks and single-class base expressions. Preserve shared lexical cells and definition-time defaults. |
| 26 | 799 | 39 | 1.02 | 7.64 | Preserve alternate paths when a closure captures on one branch and isolate global declarations in child scopes. |
| 27 | 813 | 39 | 1.05 | 7.61 | Reproduce cached evaluations in one local command and prevent malformed caches from initiating network requests. |
| 28 | 826 | 39 | 0.99 | 7.38 | Reconcile Pysa caller reports against exact graph endpoints while preserving the historical release checks. |
| 29 | 855 | 39 | 1.06 | 8.13 | Reject out-of-range list writes at known lengths and follow indexed parameters and inherited abstract methods. |
| 30 | 882 | 39 | 1.04 | 7.41 | Freeze 56 DataFlowBench cases and 124 CodeQL arguments from four additional directories. |
| 31 | 902 | 39 | 1.04 | 7.49 | Isolate explicit constructor contract effects and check mutable object controls against CPython. |
| 32 | 942 | 39 | 1.02 | 8.70 | Infer literal validation predicates and raising guards, retain evidence on rejection and invalidate stale verdicts. |
| 33 | 968 | 39 | 1.03 | 8.25 | Carry raised values and object changes into matching handlers, including cleanup, causes and re-raises. |
| 34 | 1002 | 39 | 1.06 | 8.00 | Resolve lambdas, runtime and local class methods, and mixtures of functions and callable objects. |
| 35 | 1063 | 39 | 1.10 | 8.46 | Track values across counted iterations, separate fresh objects and preserve shared closure variables. |
| 36 | 1086 | 39 | 1.21 | 10.72 | Add caller evidence to request traces and check issue locations while retaining original sink predictions. |
| 37 | 1103 | 39 | 1.10 | 8.61 | Distinguish captured environments during nested calls and seal predictions on 65 new synthetic projects. |
| 38 | 1112 | 39 | 1.06 | 8.43 | Score sealed projects against separate Pysa and PyCG references and guard every previous hit. |
| 39 | 1146 | 39 | 1.11 | 8.80 | Separate structural pattern captures, preserve shallow copies and handle proven first-case matches. |
| 40 | 1157 | 39 | 1.08 | 8.57 | Resolve parent callbacks and properties and prefer concrete caller traces over simulated default receivers. |
| 41 | 1176 | 39 | 1.10 | 8.46 | Track synchronous and asynchronous manager entry, bound results, exceptions and reverse cleanup. |
| 42 | 1200 | 39 | 1.13 | 8.60 | Preserve stopping states in Boolean expressions and resolve stable branches, literal cases and callable guards. |
| 43 | 1210 | 39 | 1.08 | 8.28 | Compare frozen engines on 78 new labeled projects and enforce per-observation retention. |
| 44 | 1219 | 39 | 1.05 | 8.03 | Follow contextlib wrappers, stack registration, callback arguments, resource transfer and reverse cleanup. |
| 45 | 1229 | 39 | 1.14 | 8.57 | Compare exact report placements and compute the minimum endpoint losses imposed by the historical budgets. |
| 46 | 1231 | 39 | 1.09 | 9.02 | Test inherited cleanup in desktop VS Code, audit dashboard dependencies and replay all release checks from local caches. |
| 47 | 1265 | 39 | 1.07 | 8.05 | Require exact Pysa issue placement and retain every protected direct hit, issue, source, caller and sink in release checks. |

## 2.0 public package verification

Windows CPython 3.14.10 passed 1,275 tests and five subtests after packaging and repository cleanup. The sample project retained the same 39 findings by rule, file, line and severity. Local warm medians were 1.17 ms in the editor fixture and 8.39 ms across the five-file project. The desktop smoke test and full offline release checks passed. The final VSIX includes updated public package metadata and documentation. Use the checksum attached to the GitHub release for this package.

## 1.6.0 candidate

Measurements use Windows, CPython 3.14.10, one warm-up, medians of 21 in-process editor checks on openai_app.py and nine parse-and-detect passes on the five vulnerable fixtures. They exclude interpreter startup, rendering and the editor delay. Small timing differences may be noise. See [release gates](development.md) for methodology. All rows passed local validation.

| Phase | Tests | Fixture alerts | Editor ms | Five files ms | Change |
| --- | ---: | ---: | ---: | ---: | --- |
| 1 | 245 | 41 | 1.98 | 13.49 | Recorded baseline and added repeatable package, security and quality checks. Six existing pairs cover just one rule each. |
| 2 | 250 | 41 | 2.12 | 11.72 | Unified rule execution and incomplete-scan handling. Omitted raw source lines. |
| 3 | 269 | 39 | 2.99 | 9.74 | Added branch, helper, module and output traces. Removed fixed interpolation and a duplicate injection warning. |
| 4 | 278 | 39 | 1.74 | 10.00 | Added 192 rewrite checks, concurrent isolation tests and a pinned SDK dataset. Covered stream and raw-response calls. |
| 5 | 286 | 39 | 1.47 | 8.27 | Reused AST indexes and bounded preview, analysis and editor concurrency costs. |
| 6 | 291 | 39 | 0.92 | 7.25 | Added SARIF, atomic report writes, local charts, host and request controls and CI dependency checks. |
| 7 | 296 | 39 | 1.00 | 8.50 | Built 1.6.0. Added typed key and Responses fixes, evidence labels, recovery checks and weekly CI. Windows desktop passed. |
