# Blind evaluation protocol

The frozen engine is 6952a972897a72a868f7fd8d9c6bcb38e179c237. The unit of evaluation is a direct synthetic observation argument in a Python test project, identified by path, line and byte column. These are two previously unused upstream repositories. A project here is a CodeQL test directory or a Pysa integration module, loaded with its own scope. Many observations share code. No production application or user project is tested.

## Selection before scoring

[Manifest](blind.json) pins immutable revisions and Git object IDs from [CodeQL](https://github.com/github/codeql/tree/35beec2e515b88daea5a6476938a92c582e385f3/python/ql/test/library-tests/dataflow/tainttracking) and [Pysa](https://github.com/meta/pyre-check/tree/d5614e0a75f539443225fce3c3c55a77cfbfb72c/source/interprocedural_analyses/taint/test/integration). Selection used filenames, project layout and the published test vocabulary. Only unrelated examples were used to learn the format. All files in each group stay on one side of the split.

- Baseline includes CodeQL default additional taint steps and generator taint tests, plus eight Pysa modules about collections, attributes, self and side effects. The normal data-flow generator test uses another vocabulary and is excluded.
- Confirmation reserves the Python 3 additional-step directory and four Pysa modules for builder, class attribute, constructor and named-tuple behavior. Keep these unopened until the new engine is frozen. Groups are related within each repository, so this second split is a fresh set of cases with shared conventions.
- The predictor erases both CodeQL outcome names, records one prediction per probe argument, hashes the predictions, then reads expected outcomes separately. It never executes samples. Pysa snapshots are read only after prediction. The test adapter recognizes synthetic source constants and calls. It approximates explicit taint statements on named variables. No source snippets or per-case names are included in reports.
- CodeQL truth comes from the authors' positive or negative assertion names. Pysa agreement measures recorded rule 5002 positions exactly at direct test sink arguments. A missing recorded issue is treated as a negative for this comparison. Pysa models, indirect sinks and positions outside these probes are not independent human judgments. Report unmatched issue positions and empty files separately. Neither comparison measures prompt-injection accuracy or proves unseen-vulnerability detection.
- Fail on hash drift, missing predictions, parse failures or incomplete analysis. Record TP, FP, FN and TN separately for each repository. Compare coverage, label fingerprints, new disagreements and corrections before updating expectations. A frozen run becomes a regression fixture after its results are read.

## Initial measurement

At the freeze, the ten baseline groups yielded 413 direct observations in 16 files. The [record](blind-before.json) contains 179 TP, 12 FP, 8 FN, 26 TN for CodeQL and 31 TP, 25 FP, 45 FN, 87 TN for Pysa. There were 15 additional Pysa issue positions outside the direct observations. Confirmation groups were not downloaded for this run. Reproduce this measurement at the benchmark commit with `python -B datasets/blind.py baseline --check datasets/blind-before.json`. Network access fetches only pinned public files. For offline evaluation pass `--cache path.json` with a Git blob ID to UTF-8 text map.

## Object-state comparison

Reproduce the [after report](blind-after.json) using `python -B datasets/blind.py baseline --check datasets/blind-after.json`. The before and after label digests match. The first comparison triggered review of only newly incorrect observations. The baseline is now development data.

| Source | TP / FP / FN / TN after | Corrected | New disagreements |
| --- | --- | ---: | ---: |
| CodeQL | 184 / 10 / 3 / 28 | 8 | 1 |
| Pysa | 41 / 12 / 35 / 100 | 28 | 5 |

The CodeQL difference concerns passing an entire object containing an external field to a probe. Live Guard reviews the object's reachable contents. Three Pysa differences concern observed writes through helpers or methods where the upstream report did not mark that direct location. Two are clean sibling reads in typed mappings where the upstream comments identify their own positives as false alarms. Keep all six as disagreements. Direct sink positions and call-site reporting can differ. The Pysa snapshot still shows many missed flows. These measurements do not authorize an automatic clean bill of health.
