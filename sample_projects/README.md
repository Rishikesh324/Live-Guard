# Python scan fixtures

The two directories are paired inputs for static analysis. Open a file in VS Code or scan the directory from the repository root.

```sh
python -m llm_sast.main sample_projects/vulnerable_app --json --output-dir reports
```

The vulnerable examples intentionally include fake, provider-shaped strings and fictional data so the scanner can identify the same patterns it would see in an application. Do not run them against a provider or replace placeholders with working keys. The secure examples illustrate selected fixes. A clean result does not establish that an application is safe.

A scan with high or critical findings returns exit code 1. An incomplete scan returns 2. Keep generated reports private.
