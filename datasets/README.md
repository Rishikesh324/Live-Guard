# Evaluation

Run `python datasets/evaluate.py` for six paired, rule-specific regression cases. Each has one positive and one negative. Additional alerts on the same code do not count toward that metric. The metamorphic suite in tests/test_validation.py checks 192 syntactic variants but they share templates and are correlated. They are not new independent labels.

## Independent source samples

Run `python datasets/check_sdk.py` with network access to fetch immutable upstream UTF-8 examples from [OpenAI](https://github.com/openai/openai-python/tree/8ddbe48997da1719780deb1adf6272af44c217c9/examples) and [Anthropic](https://github.com/anthropics/anthropic-sdk-python/tree/7258b8c478e7a40409afeaf5f6c34a95680a9d30/examples). The script verifies the blob ID, parses the sample without executing it, and checks exact request and missing explicit limit line numbers. It never sends local code. For offline checks use `--cache path.json`, a map from Git blob ID to unchanged source text. No upstream source is redistributed here.

Labels are local observations of API syntax. Development examples exposed missing stream and raw-response methods. Four previously untested OpenAI files were run after correcting those misses. The split is by file within SDK repositories, with related examples on both sides. These nine files are now regression fixtures. No claim of independently adjudicated flaws, recall on unknown patterns, or project-level generalization follows.

For a new evaluation, freeze the rule version and partition by project before tuning. Have two reviewers independently mark each rule, location and expected evidence including clean controls, adjudicate conflicts, and preserve failures and skipped samples. Report per-rule counts, precision, recall, incomplete coverage and latency separately. Keep user source out of shared results.
