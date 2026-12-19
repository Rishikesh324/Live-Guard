# Blind evaluation protocol

## Current release policy

Run `python -B datasets/compare.py --release --guard --cache-dir tmp` from the repository root. The command uses the three `blind-*.json` [fixture caches](README.md#offline-verification). The default is the repository's `tmp` directory. CI explicitly uses `--upstream` to fetch pinned public fixtures. Either check alone still runs the full replay and retention checks.

The [release evaluator](release.py) verifies the original input fingerprints, predictions and labels before comparing results. CodeQL keeps its existing probe scoring. For Pysa, it compares the line and byte column of the attributed observation against the original 269 probe labels. It also checks the full issue inventory, including reported positions outside those probes. All cohorts must satisfy both the original error budgets and the case-by-case comparison against 8fa2008. A correction in one cohort cannot offset a regression in another.

The [retention reference](pysa-retention.json) was frozen in f373723 from engine 7b57cab before the policy changed. It contains hashed identities only. The check compares exact positions and exact source, caller and destination evidence. Replacing a hit with another or changing the source reaching a protected sink fails even if totals remain constant.

| Protected observations | Baseline | Confirmation | Transfer | Total |
| --- | ---: | ---: | ---: | ---: |
| Direct arguments correctly reported at their own position | 48 | 13 | 7 | 68 |
| All matched issue positions, including the direct hits | 58 | 18 | 14 | 90 |
| Verified source, caller and sink paths | 10 | 5 | 7 | 22 |
| Distinct sinks with matched endpoint evidence | 4 | 3 | 7 | 14 |

The [paired results](#direct-placement-and-conflicting-release-criteria) have 68 hits, 10 extras, 38 misses and 153 true negatives at attributed probes. The complete issue inventory has 90 matches, 11 extras and 64 misses. The 22 verified paths cover 14 sinks. One other caller attribution remains unverified and counts as an extra. The scanner still reports the same flows. This is a measurement change on reviewed fixtures.

Keep the retention reference independent of updates to current prediction snapshots. Reproduce changes to the current reports in a separate review and investigate each new disagreement. Lost evidence must be restored. Preserve the original labels and historical reports. Use a new, disjoint split for a new first-run estimate.

Use `--raw` to display the historical sink-only comparison, `--raw counts` to reproduce its budget failure, or `--raw individual` to reproduce its individual disagreements. Historical commands cannot be combined with release checks. The following sections record the evaluation history, including earlier release holds.

## Original protocol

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

## First confirmation on the reserved groups

The two engine revisions were fixed at 6952a97 and 2dddfda before fetching the five remaining groups. An isolated copy of the original analyzer reproduced its initial report before its confirmation run. Each engine saw the same 118 direct observations in ten previously unopened synthetic files. The first [original](confirmation-before.json) and [candidate](confirmation-after.json) reports are permanent records.

| Source | Original TP / FP / FN / TN | Candidate TP / FP / FN / TN | Original F1 | Candidate F1 |
| --- | --- | --- | ---: | ---: |
| CodeQL | 57 / 8 / 1 / 3 | 57 / 7 / 1 / 4 | 0.9268 | 0.9344 |
| Pysa | 13 / 11 / 5 / 20 | 10 / 9 / 8 / 22 | 0.6190 | 0.5405 |

Seven additional Pysa issue positions were outside the direct probes. The Pysa candidate corrected nine FP and three FN but introduced seven FP and six FN. This leaves three additional misses overall. The candidate fails the paired release comparison. No per-case confirmation failure was opened or used to tune the engine. These results should accompany future revisions. Use fresh unseen groups for another independent first measurement.

Run `python -B datasets/blind.py confirmation --check datasets/confirmation-after.json` to verify the frozen candidate. Run `python -B datasets/compare.py` for changes in both directions. With `--raw counts` the historical comparison exits 1 if either FP or FN increases on either source. Routine CI verifies reproducibility and prints the decision. A reproducible result can still be unsuitable for release.

## Follow-up engine at c672289

New local tests identified missing class defaults, argument binding, shared state, method dispatch and positional record access. The updated engine was measured again after these tests passed. This is a repeat measurement. The first confirmation report remains the independent first run. At that revision no confirmation programs had been manually inspected.

| Comparison | Original TP / FP / FN / TN | Current TP / FP / FN / TN | Original F1 | Current F1 |
| --- | --- | --- | ---: | ---: |
| Initial CodeQL | 179 / 12 / 8 / 26 | 184 / 7 / 3 / 31 | 0.9471 | 0.9735 |
| Initial Pysa | 31 / 25 / 45 / 87 | 41 / 12 / 35 / 100 | 0.4697 | 0.6357 |
| Confirmation CodeQL | 57 / 8 / 1 / 3 | 57 / 7 / 1 / 4 | 0.9268 | 0.9344 |
| Confirmation Pysa | 13 / 11 / 5 / 20 | 11 / 11 / 7 / 20 | 0.6190 | 0.5500 |

Run `python -B datasets/blind.py baseline --check datasets/blind-current.json` and `python -B datasets/blind.py confirmation --check datasets/confirmation-current.json`. Run `python -B datasets/compare.py --first` to review the original comparison, or omit `--first` for current results. `python -B datasets/compare.py --raw counts` reproduces the original thresholds on sink-only predictions. A failed check does not prevent a manual upload outside GitHub.

In the confirmation Pysa groups, ten previous false alarms and three misses were corrected. Ten new false alarms and five misses appeared. The unchanged total of eleven false alarms conceals substantial case turnover. Keep the individual hashed discrepancies for review. Require a fresh blind evaluation on separate held-out projects before broad accuracy claims.

## Constructor regression review

After the first reports and c672289 were frozen, the original confirmation groups became regression data. Review of synthetic constructor mismatches identified missing delegation and incorrect factory results. New tests use locally authored classes, renamed parameters, discarded arguments, independent modules and reordered calls. Neither the scorer nor the original label files changed.

At milestone 9 the Pysa confirmation snapshot produced 13 TP, 12 FP, 5 FN, 19 TN. Recall returned to 13/18, matching 6952a97. Precision was 13/25. The strict comparison still flags one extra positive. In the [upstream constructor fixture](https://github.com/meta/pyre-check/blob/d5614e0a75f539443225fce3c3c55a77cfbfb72c/source/interprocedural_analyses/taint/test/integration/constructors.py#L55-L62), a source is passed directly to the allocator. The direct probe is at line 57. Pysa's [stored issue](https://github.com/meta/pyre-check/blob/d5614e0a75f539443225fce3c3c55a77cfbfb72c/source/interprocedural_analyses/taint/test/integration/constructors.py.models) is at the caller on line 62. Preserve the disagreement. Silencing real argument flow or admitting new label positions would undermine the comparison.

Ellipsis-only initializers may write unknown receiver state. An allocator with no explicit return does not automatically manufacture an instance from its arguments. Custom Pysa model files are outside this source-only protocol. At that point the [transfer manifest](transfer.json) reserved six additional, previously unused synthetic modules at the same Pysa revision. They remained unopened until the milestone 11 candidate was frozen.

## Mutation review

The first Pysa and both confirmation measurements were unchanged from milestone 9. Initial CodeQL moved from 184 TP, 7 FP, 3 FN and 31 TN to 182 TP, 7 FP, 5 FN and 31 TN. The two newly missed arguments are downstream of unpacking a one-element list slice into three destinations in the synthetic additional-step tests. Python would raise before either observation. Slice elements now have individual positions. Propagating every element to every destination would add spurious paths in valid programs. The evaluator continues to count both misses, with no exclusions or relabeling. The initial CodeQL reference at 6952a97 had 8 FN and 12 FP. Neither of those counts was exceeded.

The Pysa confirmation check still exceeds the original false-positive count by one. This blocked the release at that milestone. These suites are regression checks after inspection. Keep the next measurement separate.

## Reserved Pysa modules

The [six groups](transfer.json) were selected by filename to exercise class behavior and pinned in [9583945](https://github.com/Rishikesh324/Live-Guard/commit/95839452c295da47f1bd5189e3fd027d6c8df539). Both engines were frozen before retrieving these sources. The same harness ran the earlier c672289 engine and the [b2ef2a4 candidate](https://github.com/Rishikesh324/Live-Guard/commit/b2ef2a4848e401c42a63961a20edd33899f7ba14) using only the six Python inputs first. Prediction fingerprints matched when scored after fetching the six snapshots. The first comparison is retained separately. These are synthetic modules from the same repository, selected for this topic. They share conventions and are too small to estimate real-world accuracy.

| Measurement | TP | FP | FN | TN | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Prior engine](transfer-before.json) | 6 | 3 | 6 | 17 | 66.7% | 50.0% |
| [First candidate measurement](transfer-after.json) | 7 | 7 | 5 | 13 | 50.0% | 58.3% |

Five modules contributed 32 direct observations. The sixth had no direct probes. There were 26 upstream issue positions outside the scored positions. The single corrected miss and four newly reported negatives are all counted. The original per-group comparison included this split too.

### Location review

After scoring, a separate audit checked whether a reported direct negative's trace starts at an upstream issue elsewhere in the same file. The audit requires a single modeled source call on the origin line and the exact upstream byte column of that call. It ignores ambiguous lines. Six of the seven transfer disagreements counted as FP meet this condition, including all four new ones. One of twelve FP in confirmation meets it. A shared location alone cannot prove that both analyzers reported the same path. This diagnostic cannot relabel a case, adjust the metrics or waive the release gate.

To reproduce the measurements, use the checked-in harness with the appropriate engine revision. The first command stops before requesting snapshots. The second compares against the [current result](transfer-current.json). Use the same audit flag for confirmation.

```sh
python -B datasets/blind.py transfer --seal-only
python -B datasets/blind.py transfer --audit --check datasets/transfer-current.json
python -B datasets/compare.py --first
python -B datasets/compare.py --raw counts
```

Release was on hold at this milestone. Before expanding claims, obtain independent labels that distinguish the input location, intermediate calls and final observation on each path. Keep these original direct-position comparisons for regression review.

## Independent review of the 8fa2008 disagreements

The [review cohort](pysa-review.json) pins all 31 direct negatives flagged by the 8fa2008 engine. The module names, traces and labels were already known. This is retrospective validation using a different mechanism, with no new blind accuracy claim or independent human adjudication.

Run `python -B datasets/pysa_review.py` or pass `--cache-dir tmp` with the three offline caches. The [reviewer](pysa_review.py) uses the pinned syntax and upstream records independently of Live Guard predictions. It follows each issue's forward and backward roots through the exact callable and formal or result port, including field paths. Both ends must resolve within one issue to Test leaves at actual source and sink argument positions in the same file. An origin-line match alone is insufficient. The review reports surviving historical cases separately from new predictions.

| Evidence at review | Count | Decision |
| --- | ---: | --- |
| Pysa issue reaches the same direct sink via a caller | 11 | Retain, including the allocator and all four new transfer cases. A possible path in the upstream graph does not establish runtime reachability. |
| Shallow copy, alias write or shared field | 9 | Retain. Local concrete examples preserve the input, including the [builder alias pattern](https://github.com/meta/pyre-check/blob/d5614e0a75f539443225fce3c3c55a77cfbfb72c/source/interprocedural_analyses/taint/test/integration/builder_pattern.py#L68-L93). |
| Separate mapping components, repeated list positions or type metadata | 6 | Test precise projections with both safe and unsafe inputs. |
| Typed lookup | 2 | Ordinary dictionary lookups do not return the key. An arbitrary implementation may do so. |
| Empty iteration or invalid assignment | 2 | Concrete Python examples cannot reach the observation normally. Avoid assuming all exceptional paths terminate. |
| Ellipsis constructor with a separate custom model | 1 | Unknown implementation. Retain uncertainty without guessing from parameter names. |

The latter categories use manual review plus [independently authored CPython examples](../tests/test_pysa_review.py). They demonstrate language behavior, not execution of the downloaded programs. The [Pysa module snapshots](https://github.com/meta/pyre-check/tree/d5614e0a75f539443225fce3c3c55a77cfbfb72c/source/interprocedural_analyses/taint/test/integration) are an upstream analyzer's expectations. None of these categories changes scoring or the release comparison.

## Precision regression checks

The three `*-precision.json` reports are unchanged copies of the corresponding `*-current.json` reports from 8fa2008. Run `python -B datasets/compare.py --raw individual` to identify any newly incorrect raw observation relative to those snapshots, including substitutions that preserve aggregate error counts. Reproduce current reports from upstream inputs before running the guard. The historical comparison uses its original reference builds.

Milestone 15 corrected two initial Pysa negatives and one transfer negative. All earlier correct observations remained correct. The changes distinguish positions in repeated sequences, preserve the separate fields of a comprehension element and keep ordinary type metadata separate from scalar input. Comprehensions still approximate zero or more iterations. None of these repeat measurements estimates accuracy on unseen projects.

## Mapping precision

After the independent review the engine began tracking key evidence separately from dictionary values. Views retain the original dictionary reference, while materializing a list captures its current elements. Item iteration preserves the pair structure. Unbound parameters annotated as standard mappings start with unknown keys and values. Concrete calls use the supplied argument. A custom implementation that violates its annotation, dynamic deletions or unmodeled view operations may still need manual review.

The table compares the frozen 8fa2008 reports with milestone 16. All 563 project observations used their existing labels. These are repeat measurements on synthetic examples. The two CodeQL groups were unchanged.

| Pysa group | Earlier TP / FP / FN / TN | Current TP / FP / FN / TN | Current precision | Current recall |
| --- | --- | --- | ---: | ---: |
| Initial | 41 / 12 / 35 / 100 | 48 / 5 / 28 / 107 | 90.57% | 63.16% |
| Confirmation | 13 / 12 / 5 / 19 | 13 / 12 / 5 / 19 | 52.00% | 72.22% |
| Transfer | 7 / 7 / 5 / 13 | 7 / 6 / 5 / 14 | 53.85% | 58.33% |

Nine previously counted false positives disappeared. Seven previous misses were recovered. One new direct-position disagreement remains in the [upstream dictionary fixture](https://github.com/meta/pyre-check/blob/d5614e0a75f539443225fce3c3c55a77cfbfb72c/source/interprocedural_analyses/taint/test/integration/dictionary.py#L444-L481). A dynamic key enters at 479:6. The upstream issue at 480:25 reaches the key view at 448:15 through the helper's formal parameter. An unrelated constant-key write cannot clear the earlier key. The direct scorer correctly retains its recorded negative for the helper location. The upstream path supports retaining the warning and does not establish production accuracy.

### Historical checks and caller review

Routine CI reproduces the frozen reports and runs `python -B datasets/pysa_review.py --validate`. Against 8fa2008 it rejects lost positive observations even when offset by gains, any increase in either error total per group and any newly incorrect CodeQL observation. A new Pysa direct negative triggers a failure unless one upstream issue connects the precise source and sink argument positions, including a unique source column at Live Guard's trace origin. An evidence match emits a visible warning. This rule uses no case identifiers. Historical review categories play no part in this decision.

The raw per-observation check introduced in milestone 15 caught the key-view disagreement. Reproduce that historical decision with `python -B datasets/compare.py --raw individual` and `python -B datasets/compare.py --raw counts`. Both exit 1 on the stored results. Neither diagnostic accepts graph evidence as an exemption.

### Reconciliation by sink reachability

At this milestone the original position scores were still mandatory. Pysa sometimes places an issue on a caller, even when its backward trace identifies an argument in a helper. The supplemental [reachability comparison](pysa-reachable.json) uses the same 269 Pysa argument positions, including negatives, across all three splits. It asks whether that argument is reachable according to the upstream record. It does not measure vulnerabilities in deployed applications.

1. Build a second label inventory from the pinned Pysa snapshots and the fixture syntax alone. Keep every direct positive. For a caller-only label, require a single upstream code 5002 issue with one Test source and one Test sink resolved through matching callable and port links. Require the source call and sink argument at their exact syntax positions in the same file. Two multi-endpoint candidates remain uncredited.
2. Recover each earlier build's Boolean predictions using the frozen mismatch IDs and original labels. Reject mismatched label hashes, membership, error kinds and counts. These archived predictions have no saved runtime origins. Their comparison is at sink level only.
3. Require current predictions to reproduce the direct record. For **every** reported caller-only positive, check the engine's source line and unambiguous byte column against the same issue as the sink. A missing or changed witness fails the check. Unreported caller positives count as misses.

| Pysa group | Historical TP / FP / FN / TN | At 8fa2008 | At 3e8a67a |
| --- | --- | --- | --- |
| Initial | 31 / 25 / 49 / 83 | 43 / 10 / 37 / 98 | 51 / 2 / 29 / 106 |
| Confirmation | 13 / 11 / 9 / 16 | 16 / 9 / 6 / 18 | 16 / 9 / 6 / 18 |
| Transfer | 8 / 1 / 18 / 5 | 13 / 1 / 13 / 5 | 13 / 0 / 13 / 6 |

At 3e8a67a, 12 of the 23 direct negatives matched both endpoints. Ten additional caller-only labels were missed. The extra reports on confirmation and transfer compared with the historical counts disappear under the same reachability definition for both versions. The new dictionary-key observation also matches a caller path. No warning was suppressed. The 11 remaining disagreements are not all necessarily analyzer mistakes. They include aliases, shared fields, a shallow copy, an invalid index and an initializer with an external model.

Run `python -B datasets/reconcile.py --cache-dir tmp --check datasets/pysa-reachable.json` for the supplemental check. Its reference is frozen at the start of milestone 28. It rejects newly incorrect positions, lost confirmed paths and any increase in either error count over the historical projection. The original raw comparisons remain available independently.

### Indexed writes and inherited methods

Milestone 29 preserves every previously detected direct positive and all 12 earlier matched paths. Under exact positions the initial split exchanged one impossible list write for a newly reported key passed to an indexed setter. Transfer added a report inside an inherited abstract static method. Both additional reports have unique caller evidence in the pinned snapshots. The raw release checks still count both as new errors. The confirmation group did not change.

| Metric on 269 positions | At 3e8a67a TP / FP / FN / TN | Milestone 29 TP / FP / FN / TN |
| --- | --- | --- |
| Exact issue position | 68 / 23 / 38 / 140 | 68 / 24 / 38 / 139 |
| Sink reachability | 80 / 11 / 48 / 130 | 82 / 10 / 46 / 131 |

Routine validation now compares against the [updated path evidence](pysa-reachable-current.json). A separate regression test checks it against the original milestone 28 evidence. The remaining ten unsupported reports include five alias writes, three shared fields, one shallow copy and one opaque initializer. The first nine can transfer data in Python. An implementation or external contract is needed to make a stronger decision on the last. Absence of an issue at a particular position does not establish safety.

### Constructor policy sensitivity

One unresolved constructor disagreement has an explicit [upstream policy](https://github.com/meta/pyre-check/blob/d5614e0a75f539443225fce3c3c55a77cfbfb72c/source/interprocedural_analyses/taint/test/integration/constructors.py.pysa). Its stub leaves both inputs unexplained. The declaration identifies a single parameter that carries information into the constructed object. Guessing from a parameter name would risk suppressing real flows.

[The comparison](contracts.py) uses all 14 sibling `.py.pysa` input files present for the 18 pinned modules. It runs as a separate experiment on the existing 269 positions. Only an exact module, class, method, receiver and supported parameter match can activate a declaration. Four supported declarations describe a constructor source or argument propagation. The adapter lowers them to synthetic object state in memory. Only explicit `@SkipObscure` declarations can replace ellipsis bodies. A missing, ambiguous or unsupported declaration leaves the original behavior in place. No fixture, policy or transformed syntax tree is executed.

The adapter does not implement arbitrary Pysa queries, field paths, external sources, sanitizer rules or the full Pysa language. It models whole-object constructor contents. It never supplies policy to the editor, production scanner, fresh cohorts, original benchmark or release checks.

| Same exact positions | TP | FP | FN | TN |
| --- | ---: | ---: | ---: | ---: |
| Ordinary analysis | 68 | 24 | 38 | 139 |
| With explicit constructor inputs | 72 | 23 | 34 | 140 |

All five changes were in the confirmation group. The comparison rejects any newly incorrect observation relative to ordinary analysis or the [frozen experiment](pysa-contracts.json). Verify with `python -B datasets/contracts.py --cache-dir tmp --check datasets/pysa-contracts.json`. Policy inputs and predictions are fixed before loading the output snapshots. These scores are separate from the caller comparison and are not default extension results.

### Object identity controls

The [local controls](../tests/test_python_witnesses.py) exercise the three remaining disagreement families. CPython assigns a unique token through chained or distinct receivers, class state and a shallow dictionary copy. Nine observed arguments contained the token and nine did not. The static check matched the union of actual outcomes at each site. These controls support retaining the warnings. They are hand-written analogues and cannot establish upstream truth or replace any verdict.

Of the 24 exact-position negatives currently reported, 14 have matching Pysa caller traces, nine belong to the object-identity families and one depends on the constructor declaration. This accounts for the observed differences without changing the release criteria. The approach does not resolve every missing positive.


### Exact caller attribution

[Milestone 36](pysa-locations.json) makes a second prediction before reading Pysa snapshots. For every observed request, the engine looks for a unique argument, key or receiver whose pre-call state contains a prefix of the observed trace. At most 128 values are visited. Ambiguity or an exhausted budget leaves the original trace intact. The editor keeps the finding on the request. The comparison records the proposed argument position for each invocation before witnesses at a shared sink are merged. This step never uses labels to choose a caller.

The supplemental scorer compares the set of reported positions to **all** distinct rule 5002 issue positions in the pinned modules. It includes positions outside the direct sink inventory. It makes no assumptions about the number of true negatives. In a separate check, one upstream issue must connect the predicted source, argument at the caller and final sink, each at the exact line and byte column. Multiple sources on one line cannot receive this credit.

| Split | Matched issue positions | Extra | Missed | Confirmed caller paths / attributed paths | Distinct supported sinks |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | 58 | 2 | 33 | 10 / 11 | 4 |
| Confirmation | 18 | 9 | 7 | 5 / 5 | 3 |
| Transfer | 14 | 0 | 24 | 7 / 7 | 7 |

The extra caller observation in [mutate_self.py](https://github.com/meta/pyre-check/blob/d5614e0a75f539443225fce3c3c55a77cfbfb72c/source/interprocedural_analyses/taint/test/integration/mutate_self.py#L77-L85) is identified by the fixture author as a missed issue. It still counts as an extra. Ten other extra positions remain as described in the object identity and constructor reviews.

The direct inventory remains 68 TP, 24 FP, 38 FN and 139 TN. All 68 direct hits remain at their original positions. The supplemental caller check protects the 14 distinct direct negatives with exact caller evidence, including all three new disagreements against the precision guard. The historical transfer budget is three direct negatives. Seven are independently supported by caller records, so meeting this budget by removing detections would discard at least four supported sinks. Confirmation still exceeds its historical budget by one. The constructor policy experiment remains separate. Both raw diagnostics still fail. See the current policy for the additional verification required.

Run `python -B datasets/locations.py --cache-dir tmp --check datasets/pysa-locations.json`. The check rejects displaced historical positives, lost caller witnesses, additional unsupported attributions, new issue errors and changed raw predictions. These examples have been reviewed.


### Direct placement and conflicting release criteria

The [placement report](pysa-placement.json) scores positions on the same 269 labeled probes. [Attribution](locations.py) records the location of each observation before the model snapshots are read. A probe counts as reported when any observation is placed on its exact line and byte column, even one from another sink. An unmatched caller still counts against the full issue inventory. No source, fixture name or reference label influences where a report is placed.

| Group | Raw reachable TP / FP / FN / TN | Attributed positions TP / FP / FN / TN | Protected caller-only sinks | Old FP budget |
| --- | --- | --- | ---: | ---: |
| Baseline | 48 / 5 / 28 / 107 | 48 / 1 / 28 / 111 | 4 | 25 |
| Confirmation | 13 / 12 / 5 / 19 | 13 / 9 / 5 / 22 | 3 | 11 |
| Transfer | 7 / 7 / 5 / 13 | 7 / 0 / 5 / 20 | 7 | 3 |

All 68 direct hits remain at the same coordinates. All 14 caller-only sinks have exact upstream path evidence. The two columns measure different events on a reviewed set. Their difference is not an improvement in detector accuracy. The full inventory still has 90 issue positions matched, 11 extras and 64 misses. The new measurement passes the historical error budgets and introduces no individual placement error against the precision baseline.

[Constraint checks](placement.py) intersect the observed negative probes with the independently confirmed caller endpoints. Even eliminating every unconfirmed warning leaves seven required transfer sinks, four above budget. Two baseline observations and one transfer observation are also required by the endpoint check and forbidden by the individual raw check. Confirmation exceeds its raw budget by one, with no corresponding lower-bound conflict.

Run `python -B datasets/locations.py --cache-dir tmp --check datasets/pysa-locations.json --placement-check datasets/pysa-placement.json`. Use `--placement-output tmp/observed.json` to save a fresh comparison. The [current release policy](#current-release-policy) adds explicit retention checks to the placement measurement.
