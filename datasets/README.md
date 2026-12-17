# Evaluation

Run `python datasets/evaluate.py` for six paired, rule-specific regression cases. Each has one positive and one negative. Additional alerts on the same code do not count toward that metric. The metamorphic suite in tests/test_validation.py checks 192 syntactic variants but they share templates and are correlated. They are not new independent labels.

## Independent source samples

Run `python datasets/check_sdk.py` with network access to fetch immutable upstream UTF-8 examples from [OpenAI](https://github.com/openai/openai-python/tree/8ddbe48997da1719780deb1adf6272af44c217c9/examples) and [Anthropic](https://github.com/anthropics/anthropic-sdk-python/tree/7258b8c478e7a40409afeaf5f6c34a95680a9d30/examples). The script verifies the blob ID, parses the sample without executing it, and checks exact request and missing explicit limit line numbers. It never sends local code. For offline checks use `--cache path.json`, a map from Git blob ID to unchanged source text. No upstream source is redistributed here.

Labels are local observations of API syntax. Development examples exposed missing stream and raw-response methods. Four previously untested OpenAI files were run after correcting those misses. The split is by file within SDK repositories, with related examples on both sides. These nine files are now regression fixtures. No claim of independently adjudicated flaws, recall on unknown patterns, or project-level generalization follows.

For a new evaluation, freeze the rule version and partition by project before tuning. Have two reviewers independently mark each rule, location and expected evidence including clean controls, adjudicate conflicts, and preserve failures and skipped samples. Report per-rule counts, precision, recall, incomplete coverage and latency separately. Keep user source out of shared results.

## External labels for v2

Run `python -B datasets/independent.py --check datasets/baseline-1.6.json` on the original engine. Use `--output results.json` to inspect each disagreement or `--cache path.json` for a verified offline run. Only the manifest, metrics, fingerprints and IDs are stored in Git. CI checks content IDs before parsing, rejects missing annotations and incomplete scans, and detects newly incorrect cases even when aggregate scores stay unchanged. No sample is imported or run. The requests fetch public fixture paths only.

* **Control** uses 46 annotated sink lines across ten selected synthetic Python [Semgrep tests](https://github.com/semgrep/semgrep/tree/b311e7bbeed2ac31758514be1eaf4942242979ee/tests). Selection covers loop exits, branches, exceptions and basic propagation with single-line [ruleid and ok labels](https://docs.semgrep.dev/writing-rules/testing-rules). An isolated adapter maps artificial sources, sinks and sanitizers to our value domain. This measures propagation agreement, excluding production API recognition. It does not assert that upstream expectations prove Python reachability.
* **Prompts** uses 21 positive and nine negative synthetic Python [Whitney prompt injection fixtures](https://github.com/transilienceai/whitney/tree/8e761ff5fab20cf1d9ca0ada245174040c5c55d5/tests/corpus/prompt_injection) from the first tier. Exclude real application extracts and deferred labels. A file matches when production detection emits 002 or 004 with a source trace. Generic formatting warnings are excluded. Whitney credits some mitigations where Live Guard still shows an external flow, so a disagreement requires review. Categories do not share a unit of analysis and are never pooled.

The frozen 1.6 baseline is the pre-change measurement. These small, purpose-selected collections become regression data once inspected. Preserve upstream labels and keep new evaluations separate. Do not infer performance on unseen projects or treat a guard call as a guarantee of safety.

### Control-flow comparison

Run `python -B datasets/independent.py --check datasets/control-v2.json` to reproduce the first 2.0 comparison. The new graph eliminates nine upstream-negative disagreements. [try_finally1.py line 18](https://github.com/semgrep/semgrep/blob/b311e7bbeed2ac31758514be1eaf4942242979ee/tests/tainting_rules/python/try_finally1.py#L18) remains labeled positive. The inner unconditional raise propagates through both finally suites. The last sink is unreachable under this model. Retain it as one false negative against upstream labels and lock that semantic decision with an independent nested-finally test. No other case changed.

### Indirect content comparison

The current command is `python -B datasets/independent.py --check datasets/expected-v2.json`. When comparing historical results, check out the matching engine revision as well. The [current report](expected-v2.json) records 19 TP, 6 FP, 2 FN and 3 TN for prompt files. Remaining misses involve implicit agent tool results and inter-agent handoff. The six negative disagreements involve filters, classifiers or validation wrappers. Live Guard continues to show evidence where it cannot establish that the checked value alone reached the request. The unchanged control result retains the one upstream-positive discrepancy.

During development, unpacking introduced a new negative disagreement. The regression gate caught it. The engine now pairs the output and verdict of [LLM Guard scan_prompt](https://github.com/protectai/llm-guard/blob/main/docs/get_started/quickstart.md) with a recognized injection scanner. It requires a passing branch for all verdicts to narrow rule 004. Tests cover unchecked results, reassignment, shadowed functions and alternate paths. An accepted value keeps its external trace and can still trigger rule 002. No claim about runtime scanner efficacy follows.

## Masked project benchmarks

See the [protocol and split](BLIND.md) for the independent project evaluation. The two groups of metrics use different oracles. Compare like observations across engine revisions. The [six additional Pysa modules](BLIND.md#reserved-pysa-modules) compare c672289 and b2ef2a4. Use the separate transfer results when reviewing these changes.
