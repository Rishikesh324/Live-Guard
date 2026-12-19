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

## External call and literal-flow labels

The [manifest](external.json) pins two previously unused upstream repositories. [PyCG's micro-benchmark](https://github.com/vitsalis/PyCG/tree/a159b6d8ee83542bef260c18472f47ff386268e4/evaluation/micro-benchmark) supplies hand-written call graphs. [Joern's Python tests](https://github.com/joernio/joern/blob/f6a27cb800470afc0d7714dbf956fbf65c80e926/joern-cli/frontends/pysrc2cpg/src/test/scala/io/joern/pysrc2cpg/dataflow/DataFlowTests.scala) supply literal-flow assertions. These measure prerequisites for detection. Neither supplies labels for actual application vulnerabilities. No downloaded source is run or redistributed.

Run `python -B datasets/external.py initial --check datasets/external-current.json`. Use `--cache tmp/external-initial.json` for a local UTF-8 Git blob map. The comparator rejects incomplete analysis, missing or ambiguous labels, changes in coverage and newly incorrect cases. Historical scores below use engine 2ae46a2.

- PyCG uses 28 single-module class and dynamic lookup cases selected by topic, then source hash, with additional allocation cases. The evaluation records calls reached from the module, excluding standalone editor previews. It counts distinct edges between the module or a named local function and a named local function or method. Built-ins, external destinations and unnamed functions are outside scope. The 24 excluded edges are counted separately. Predictions were sealed using only Python inputs before downloading the corresponding graph labels. The engine found 45 of 64 expected local edges, with zero extra edges. There is no true-negative denominator.
- Joern uses nine default positive tests and two negative controls with a separate cross-argument policy. The pinned Scala fixture was inspected for compatible selector syntax, so this part was not blind. Only cases with one literal and one identifiable observation are selected. A synthetic adapter marks the literal and measures the selected argument. Joern's own assertions determine expected flow. The baseline matched seven of nine positives and both negative controls. The groups have different policies and very small denominators.
- The [initial report](external-initial.json) is regression data after review. Eighteen further PyCG inputs in the inheritance and dictionary groups were reserved by metadata only, excluding a calibration example. Keep them separate from initial development. Shared upstream conventions and topic selection limit generalization.

### Computed field checks

The [development reference](external-current.json) now covers 64 of 64 named PyCG edges with zero extra edges, all nine Joern positive assertions and both separate negative controls. These cases informed development. CI uses the stricter reference and checks that it preserves earlier correct observations. The adapters and the label set are unchanged.

A separate [generated regression test](../tests/test_dynamic.py) compares 80 traces of 12 operations each against a Python dictionary of marker values. It uses a fixed seed and four generated field names per trace. The engine sees source text only. Before computed updates (51efd52), all 135 positive and 185 negative final reads triggered the instruction rule. After computed updates the 135 positives still trigger and the 185 negatives are clear. These authored tests measure a narrow mutation model. They do not estimate field performance on other projects.

### Reserved evaluation

The [earlier engine](external-reserved-before.json) at 2ae46a2 and [frozen candidate](external-reserved.json) at ce64c95 used the same adapter. Their prediction hashes were recorded on [PR 2](https://github.com/Rishikesh324/Live-Guard/pull/2) before retrieving the graph labels. Both hashes matched after scoring. This is a source-disjoint split from the same PyCG repository, with 18 programs, 35 named local edges and 12 other edges outside the protocol. No program was skipped.

| Revision | Matched | Extra | Missed | Edge precision | Edge recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| 2ae46a2 | 17 | 0 | 18 | 100% | 48.57% |
| ce64c95 | 29 | 1 | 6 | 96.67% | 82.86% |

All 17 earlier matches remained. Twelve misses were corrected. The extra edge called the left-hand function after a right-hand dictionary entry replaced it. This blocks the stricter reserved comparison. The six remaining misses involve nested functions, implicit key comparisons and dynamically constructed bases. The reserved labels are now regression data. Run `python -B datasets/external.py reserved --check datasets/external-reserved.json` for the candidate comparison and use `external-reserved-before.json` for the earlier baseline.

After freezing the engine, a [separate authored model](../tests/test_constructor_mutations.py) enumerated 152 programs and 456 field observations with and without visible initializer bodies, inheritance, alias writes, deletion and helper calls. For a missing body the model permits storage in either slot or neither. Both engines found all 130 possible positive reads. Extra alerts fell from 118 to zero. These checks measure agreement with a particular model of possible writes. They cannot prove the behavior of an external constructor or substitute for independent labels.

Before repairing the newly exposed regression, [16 more inputs](external-followup.json) were selected by metadata. For each of the PyCG operators and lists groups, take the first eight single-file cases with graphs sorted by source blob hash, excluding already selected sources. Keep this group separate.

### Dictionary union correction

The [post-review rerun](external-reserved-current.json) has 29 matched edges, zero extra and six misses. Earlier matches remain intact. The analyzer evaluates both operands before making a shallow copy, applies the existing mapping overlay to ordinary dictionaries, and preserves the original value for optional overrides. Unknown operands and custom operators still require review. The [regression tests](../tests/test_mapping_union.py) include 80 generated chains compared with explicit updates. This is a correction on reviewed cases. The first reserved evaluation remains the independent result. Run `python -B datasets/external.py reserved --check datasets/external-reserved-current.json`.

### Additional pre-label check

The first prediction-only run on the 16 additional cases stopped with incomplete analysis at 94999f7. A list lookup through a numeric parameter included an incompatible callback that re-entered the caller. The source with blob ID `0b786d0066c5ae8cae62f89f917bceb4bfde0fe5` was inspected for diagnosis before retrieving any graph labels. Count this source as development data and report the other 15 separately. No case was dropped. The earlier baseline completed all 16.

An experiment tracking small integer indices throughout the heap changed a previously detected Pysa label. The fixture describes a neighboring index as a false alarm, but the published snapshot marks it positive. The experiment was discarded and that label remains unchanged. The narrower correction validates arguments for multiple possible Python callbacks. It leaves unknown decorators and unpacking conservative. Actual recursive paths still report incomplete analysis.

### Additional results

Both pre-label hashes on [PR 2](https://github.com/Rishikesh324/Live-Guard/pull/2) matched the scored results. Compare [2ae46a2](external-followup-before.json) with [b5ee625](external-followup-current.json). All 16 programs completed. The comparison excludes 13 edges outside the named local scope.

| Inputs | Earlier matches | Revised matches | Earlier extra | Revised extra |
| --- | ---: | ---: | ---: | ---: |
| 15 uninspected programs | 6/26 | 16/26 | 0 | 0 |
| One inspected program | 1/2 | 2/2 | 0 | 0 |
| Combined | 7/28 | 18/28 | 0 | 0 |

No earlier match was lost. The 10 remaining misses were in the operator group. Run `python -B datasets/external.py followup --check datasets/external-followup-current.json` for an individual regression check. The [test](../tests/test_external.py) verifies the seals and the separation of the inspected program using its two local edges. All these cases now serve as regression data. Each new independent evaluation needs a separate selection.

### Timing comparison

On the same Windows CPython 3.14.10 installation, six paired runs alternated the order of 2ae46a2 and b5ee625. Each fresh process warmed up once and used 21 editor and nine five-file project samples from the validation fixture. The median of run medians increased from 1.156 to 1.288 ms for editor analysis and from 8.390 to 8.846 ms for project scanning. Both engines produced 39 project findings. These local timings exclude editor startup and vary with host load.

### Implicit method regression checks

After reviewing the first runs, implicit method analysis recovered the two dictionary key edges in the [reserved programs](external-reserved-protocols.json) and the ten remaining edges in the [operator and list programs](external-followup-protocols.json). The reruns matched 31/35 and 28/28 local edges with no extras. Reproduce these with `python -B datasets/external.py reserved --check datasets/external-reserved-protocols.json` and `python -B datasets/external.py followup --check datasets/external-followup-protocols.json`. The earlier results remain available for comparison. These are now development checks.

The model distinguishes actual return values from receiver fields and follows selected implicit calls without executing scanned code. Possible equality comparisons preserve the path where no comparison occurred. Generator yields are merged, so this does not model suspension order, infinite iterators, exact numbers of equality probes, arbitrary descriptors or custom native behavior.

### Scope and base resolution rerun

Following local helper calls and resolving single-class base expressions matched the remaining four named calls on the [reviewed reserved cases](external-reserved-scopes.json). This is a development rerun on the same 35 edges. Use `python -B datasets/external.py reserved --check datasets/external-reserved-scopes.json`. The call recorder forwards the closure environment to the engine. The scoring rule, graph labels and original prediction seals are unchanged.

The [project confirmation report](confirmation-current.json) also removed one CodeQL false positive. A nested function named like a built-in constructor returns a fixed value and ignores its argument. The previous analyzer propagated the argument. CodeQL confirmation changed from 57 true positives, seven false positives and one miss to 57, six and one. All other observations, including every Pysa position, were unchanged.

### Branch isolation checks

The local [scope controls](../tests/test_scopes.py) generate 108 small functions from two initial states, three possible actions on each branch, two placements for a nested callback and three possible final updates. The independent Boolean model checks both paths before and after the final update, giving 216 selected reads. No generated source is executed. These authored regression cases complement upstream results. The stress runner separately checks that 100 returned closures keep 50 input-bearing and 50 fixed calls distinct.

### Offline verification

From the repository root run `python -B tools/validate.py --cache-dir tmp` to use local fixture caches. Supply a different directory if needed. The command checks the package, tests, workloads, pinned SDK and independent examples, all three graph groups, all three project groups, the Pysa reviews and constructor comparison, and the fresh and sealed synthetic cohorts. Add `--release-checks` to verify dependency consistency, reserved graphs and the [location and retention requirements](BLIND.md#current-release-policy). With this flag the cache defaults to the repository's `tmp` directory. The [placement comparison](BLIND.md#direct-placement-and-conflicting-release-criteria) protects the same coordinate inventory. The desktop smoke test and live dependency audit remain separate.

Each file below is a UTF-8 JSON object keyed by 40-character lowercase Git blob IDs. Values are the exact text of the upstream files including line endings. Caches are local inputs excluded from version control. Supply both the Python inputs and the graph or model labels when required.

| Files | Contents |
| --- | --- |
| `sdk-cache.json` | SDK examples |
| `pysa-inputs.json` | Fourteen declarative model inputs for the [constructor comparison](BLIND.md#constructor-policy-sensitivity) |
| `holdout.json` | Source and expected-result objects for the [78-project manifest](holdout.json) |
| `unseen.json` | Python sources, Pysa snapshots and PyCG call graphs from the [sealed manifest](unseen.json) |
| `fresh.json` | All 62 Python sources and 56 DataFlowBench case files from [the fresh manifest](fresh.json) |
| `independent-v2.json` | Independent control and prompt examples |
| `external-initial.json`, `external-reserved.json`, `external-followup.json` | PyCG inputs and reference graphs, plus Joern assertions for the initial group |
| `blind-baseline.json`, `blind-confirmation.json`, `blind-transfer.json` | Masked project inputs and paired Pysa snapshots |

The loader rejects absent, oversized or malformed cache files, duplicate IDs, invalid entries and missing requested objects. Each cache is limited to 32 MiB and each requested blob to 256 KiB. Content IDs are checked before parsing source. A supplied cache never falls back to a network download. Running the individual dataset scripts without a cache retains their existing download behavior.

## Fresh paired flow and guard evaluation

The [manifest](fresh.json) pins new inputs from [DataFlowBench](https://github.com/BrokkAi/dataflowbench/tree/90f0f174f23c93b7185a5bb1492051e0584c64ec/cases/taint/python) and [CodeQL](https://github.com/github/codeql/tree/35beec2e515b88daea5a6476938a92c582e385f3/python/ql/test/library-tests/dataflow/tainttracking). The local engine was frozen at a23446e. Predictions from that version and an archive of 3e8a67a had the same digest, `48f6d6d84951849c4160ee16eda085567c4000e5622eddebaf03377e7da63767`, before opening the separate verdict files. The [first scores](fresh-before.json) consequently apply to both. No downstream engine change was made to optimize this result.

- DataFlowBench supplies 28 paired Python templates. The alias-propagation pair was used to understand the format and excluded. Policy-specific model and native families and explicitly recursive families are out of scope for this bounded, ordinary source/sink adapter. The adapter checks one question per file. Does a declared source reach any invocation of the declared sink? It validates the author's explicit flow or non-flow against both declaration anchors. It never infers the verdict from a filename.
- CodeQL supplies four previously unused directories with the supported assertion vocabulary. The basic directory lacks these assertions. Each file is isolated. Count one observation per assertion argument. Both verdict names become identical observation calls. The custom group includes policy assumptions the general engine does not share. It receives no fixture-specific sanitizer rules.
- These are independently authored synthetic fixtures, with related cases within families. Public directory names and inline assertions reveal outcomes to readers. The evaluation masks them from the engine and uses a neutral path. This is not an independently administered blind trial. The two groups use different units, so their scores stay separate. Neither estimates detection rates for deployed projects.

| Group | Files | TP | FP | FN | TN |
| --- | ---: | ---: | ---: | ---: | ---: |
| DataFlowBench | 56 | 25 | 1 | 3 | 27 |
| CodeQL common sanitizer | 1 | 29 | 9 | 0 | 6 |
| CodeQL custom sanitizer | 3 | 36 | 35 | 0 | 0 |
| CodeQL instance tests | 1 | 2 | 1 | 0 | 0 |
| CodeQL global propagation | 1 | 1 | 0 | 1 | 4 |

DataFlowBench disagreements involve an anonymous implementation, two exception paths and a loop. CodeQL had 45 false positives across 55 negatives. All 35 custom sanitizer negatives were reported. An arbitrary predicate name or type check cannot establish that an input is safe for an LLM. Future work should test explicit, context-specific validation contracts and exception flow with separate controls.

To reproduce offline, use the following commands. The first pass needs only source objects. The second requires the full cache. Omitting the cache option downloads the pinned public fixtures.

```text
python -B datasets/fresh.py --cache tmp/fresh.json --seal-only --output tmp/predictions.json
python -B datasets/fresh.py --cache tmp/fresh.json --seal tmp/predictions.json --check datasets/fresh-before.json
```

Both the offline suite and CI compare label hashes, coverage and individual disagreements. A lost detection cannot be offset with a gain elsewhere. The first results are now a regression set.

## Scalar validation regression checks

Milestone 32 reuses the [first synthetic evaluation](fresh-before.json) as a regression suite. The [guard results](fresh-guards.json) cover identical files, labels and positions. These results measure changes on reviewed fixtures. They cannot establish generalization to unseen repositories.

| CodeQL group | TP | FP before | FP now | FN | TN now |
| --- | ---: | ---: | ---: | ---: | ---: |
| Common sanitizer | 29 | 9 | 2 | 0 | 13 |
| Custom sanitizer | 36 | 35 | 6 | 0 | 29 |
| Instance tests | 2 | 1 | 1 | 0 | 0 |
| Global propagation | 1 | 0 | 0 | 1 | 4 |

DataFlowBench and the original three Pysa and CodeQL project splits were unchanged. Guards require literal equality, finite membership or the appropriate inverse condition. A simple local validator may raise on rejection. A caught failure keeps the original evidence. Direct scalar copies and stored verdicts require the same two bindings. Joins discard these relationships and a 16-entry cap limits memory.

Unknown predicates, comparisons against uncontrolled values and escaping for a different context remain untrusted. A repeated transformation or field read may produce a different value. The six custom disagreements involve these cases. The scanner does not learn policies from benchmark labels or function names. Python's dynamic rebinding and custom equality on unknown values remain limitations.


## Exception propagation regression checks

Milestone 33 recovered the explicit exception payload and cross-call mutation cases in [DataFlowBench](fresh-exceptions.json). Both corresponding negative cases remained clear. The anonymous implementation still produced a miss and the loop case still produced an extra report. All four CodeQL groups stayed at the [guard results](fresh-guards.json). Neither the original Pysa labels nor the earlier CodeQL project observations changed.

| DataFlowBench on 56 reviewed files | TP | FP | FN | TN |
| --- | ---: | ---: | ---: | ---: |
| Before exception propagation | 25 | 1 | 3 | 27 |
| With exception propagation | 27 | 1 | 1 | 27 |

Reproduce with `python -B datasets/fresh.py --cache tmp/fresh.json --check datasets/fresh-exceptions.json`. The local suite and CI now check the [counted loop reference](#counted-loop-regression-checks). Tests compare each newer reference to its predecessor, including the original first run. Two additional Python hash seeds reproduced prediction digest `f0a51f8e95aca32b8cc963b2706737628a0066e2cccf1ca097bc6816f241c684`.

The [exception controls](../tests/test_exceptions.py) check typed handlers, clean and marked argument positions, writes through aliases, replacement and re-raise behavior, cross-module cleanup and the editor trace for a rejected input. They use inert snippets and known expectations. This rerun measures regressions on reviewed cases. It provides no estimate of production recall.


## Dynamic dispatch regression checks

The [dispatch rerun](fresh-dispatch.json) recovered the anonymous implementation case. The upstream pair selects one of two lambdas. Only the selected callback forwards its argument in the positive case. This brings DataFlowBench to 28 TP, 1 FP, 0 FN and 27 TN on reviewed examples. CodeQL and all original project splits were unchanged.

[Local checks](../tests/test_dynamic_classes.py) also exercise nested classes and the three-argument form of `type`, inherited methods, receivers combined with captured variables, callback tables and shadowed builtins. The analyzer never invokes those classes. Unsupported dynamic bases and namespace keys, metaclasses, custom allocators and decorators can still require manual review.

Reading an integer position through a callback uses a known small integer argument. Indirect indexed writes remain conservative. An experiment applying the same precision to writes removed a Pysa positive on a neighboring list position. The upstream source calls that position a false positive. The frozen label and original write behavior were retained. No case identifiers or label exemptions were added to the engine.


## Counted loop regression checks

The [loop rerun](fresh-loops.json) removed the remaining DataFlowBench false alarm. Each detected positive stayed detected. These 56 synthetic observations have already been reviewed. Scores describe regression coverage only.

| Reference | TP | FP | FN | TN |
| --- | ---: | ---: | ---: | ---: |
| Exception propagation | 27 | 1 | 1 | 27 |
| Dynamic dispatch | 28 | 1 | 0 | 27 |
| Counted loops | 28 | 0 | 0 | 28 |

Run `python -B datasets/fresh.py --cache tmp/fresh.json --check datasets/fresh-loops.json` with the pinned offline cache. Two Python hash seeds reproduced prediction digest `c5aee49d5cf1612f4c93f8031f22bd38757b86b096be7bb0929d21303594a10c`. The four supplemental CodeQL groups combined still have 68 TP, 9 FP, 1 FN and 46 TN. The original split results and the Pysa release checks are unchanged.

The [loop controls](../tests/test_counted_loops.py) compare 432 final reads in 216 generated programs with a separate Boolean model of assignment and propagation. Additional cases cover early exits, cleanup, signed steps, large counts, shadowed names, shared closure variables and fresh objects. Unknown iterators may run zero or many times. Counts above eight and loops that exceed the graph expansion budget can merge values from different iterations.


## Sealed project evaluation

The [manifest](unseen.json) pins 13 previously unused Python modules from the [Pysa synthetic integration suite](https://github.com/meta/pyre-check/tree/d5614e0a75f539443225fce3c3c55a77cfbfb72c/source/interprocedural_analyses/taint/test/integration) and 52 unused single-file projects from [PyCG](https://github.com/vitsalis/PyCG/tree/a159b6d8ee83542bef260c18472f47ff386268e4/evaluation/micro-benchmark/snippets). Both upstream repositories were used for earlier projects. These are new fixtures within known benchmark families. No deployed software is assessed.

Module names were chosen from the public file index for call handling, arguments, control flow and expression behavior, with no sibling constructor or custom model files. Every module has a separate snapshot. The graph cohort covers closures, lambdas, keyword arguments and control flow. The adapter handles one source file per project. The multi-file main guard example and explicitly recursive cases were excluded before fetching source. Different projects can have identical expected graphs. The loader rejects repeated source IDs or previously used project paths.

At bc80b66 the [preflight](unseen-preflight.json) completed all 13 modules and 51 of 52 graph projects. A wrapper created by a different call to the same factory incorrectly hit the recursion guard. The guard now distinguishes captured environments and still limits call depth to eight. On the source-only cache, all 64 completed predictions stayed the same. The [seal](unseen-seal.json) records both full prediction hashes and the manifest. Two Python hash seeds, 41 and 107, reproduced it before downloading any labels. The one project that informed the fix is always scored separately. No label was used to adjust the engine before sealing.

```console
python -B datasets/unseen.py --cache tmp/unseen-sources.json --seal-only --output tmp/seal.json
python -B datasets/unseen.py --cache tmp/unseen.json --seal tmp/seal.json
```

The first command needs only the 65 source blobs. The second checks all predictions against the supplied seal before reading either set of labels. When given the original seal it also checks the 64 completed predictions against preflight. Use commit b0e5c8c to reproduce the first scores. It requires the same source blobs and the separate model and graph objects. Omit the cache options to retrieve pinned public fixtures. Neither pass executes the fixtures.


### First results from the sealed projects

The [first report](unseen-first.json) uses the unmodified package from b0e5c8c. The source-only predictions were committed before the 65 matching label objects were fetched. A third hash seed, 829, reproduced the seal. Offline validation and the workflow compare per-position and per-edge mistakes. An improvement cannot offset a newly lost hit.

| Measurement | Matched positives | Extra | Missed | True negatives |
| --- | ---: | ---: | ---: | ---: |
| Pysa direct arguments | 28 | 19 | 5 | 12 |
| All Pysa issue positions | 43 | 15 | 12 | Unspecified |
| PyCG named local edges, 51 untouched projects | 85 | 20 | 0 | Unspecified |
| PyCG named local edges, one diagnostic project | 4 | 0 | 0 | Unspecified |

The Pysa rows use different observation units. All 13 modules are counted, including two without direct probes. Of 20 proposed caller paths, 15 agreed on all three positions. None of the 28 direct positives was displaced. Six extra issue reports came from pattern captures, six from inheritance and three from nested callbacks. A mismatch warrants review because these upstream records describe a different analyzer's behavior.

PyCG counts only calls from the module or a named local function to a named local function. This omits 43 reference edges, including anonymous and external nodes. Nine projects have no in-scope reference edges and remain included for extra reports. Nineteen extra edges came from control flow and one from closures. The counts cannot establish coverage of arbitrary lambdas or production applications. The fixture groups have now been reviewed.


### Pattern capture regression checks

The [reviewed rerun](unseen-patterns.json) projects the subject of a sequence or mapping pattern into its captured fields. Named remainders receive a separate shallow container. Three different Python hash seeds reproduced the new report. The two PyCG groups and all original Pysa predictions were unchanged.

| Pysa measurement | First TP / FP / FN | Reviewed TP / FP / FN |
| --- | ---: | ---: |
| Direct sink arguments | 28 / 19 / 5 | 30 / 13 / 3 |
| All issue positions | 43 / 15 / 12 | 45 / 9 / 10 |

All previously correct positive observations stayed detected. The complete-position comparison improved from 74.14% to 83.33% precision and from 78.18% to 81.82% recall. These figures describe the same reviewed synthetic examples. The first and second runs do not form two independent estimates. A missing upstream issue can still represent a valid flow.

Run `python -B datasets/unseen.py --cache tmp/unseen.json --check datasets/unseen-patterns.json` for the current reference. [Local tests](../tests/test_patterns.py) check 128 generated sequence and dictionary cases against ordinary value selection, plus nested aliases, guard failure, alternatives, captured locals and opaque shapes. Unknown classes, partial matching and mutable subjects still require review. The first case can eliminate a fallback only when literal syntax proves structural success or the pattern itself is unconditional. A failed guard still reaches the next case.


### Inherited method traces

The [receiver comparison](unseen-methods.json) prioritizes an observed caller over a default instance created to preview a method. It only consolidates duplicate paths when the same source reaches the same sink. An initializer-independent write in a standalone method remains a distinct observation. A broader prototype lost three paths in the original suite and was rejected.

All 45 matched issue positions and all 30 direct hits in the reviewed modules were retained. Extra issue positions decreased from nine to three. The number of direct disagreements did not change. The editor keeps the request location and prefers a concrete trace. The analyzer also resolves saved parent callbacks and properties against the runtime inheritance order.


### Context manager comparison

The [context report](unseen-contexts.json) recovers two Pysa issue positions for entry-time writes and one [CodeQL direct hit](blind-current.json). It also finds the post-exit value in the [upstream context manager test](https://github.com/meta/pyre-check/blob/d5614e0a75f539443225fce3c3c55a77cfbfb72c/source/interprocedural_analyses/taint/test/integration/context_manager.py#L42-L59). The snapshot has no issue there. The author marks the absent issue as a false negative. Independently authored [Python controls](../tests/test_managers.py) confirm the effect of writes on entry and exit.

The old strict comparison reports that extra position. It remains in both mismatch maps. The version transition test records the one disagreement and checks that no direct or issue match was lost. Future comparisons use all positions in the new report. Totals are 47 matches, four extras and eight misses for issue positions. The original Pysa release results are unchanged. No external fixture was executed.


### Branch and expression regression

The [control-flow reference](unseen-conditions.json) retains all 85 previously matched local PyCG edges on the 51 reviewed projects and reduces extra edges from 20 to nine. The separate diagnostic project retains all four edges. The Pysa results are unchanged. Boolean expressions now retain distinct possible stopping states and resolve proven scalar conditions. Simple literal matches, unambiguous function identity and closed local callable checks can select a branch. Nonliteral while headers keep both successors. Pruning those headers using their first incoming values lost an existing independently labeled hit and was rejected.


### Paired control-flow holdout

The [78-project manifest](holdout.json) uses previously unused projects from the pinned Pysa and PyCG suites. Selection used names, file sizes and public index metadata. It includes 15 Pysa modules without sibling policy files and all 63 single-file PyCG projects across context managers, exceptions, comprehensions, structural matching and tuples. The loader checks disjointness against the earlier split and graph inventories, including the original 65-project suite. This is transfer within two known benchmark families.

The [before seal](holdout-before-seal.json) uses the engine archived from 0e45e49. The [candidate seal](holdout-candidate-seal.json) uses e9d84dd. Both engines ran on the same 78 sources through the same adapter before expected results were fetched. Both completed all projects. The first pass is `python -B datasets/unseen.py --holdout --cache tmp/holdout-sources.json --seal-only --output tmp/candidate.json`. The cache contains inert text keyed by verified Git object ID. The runner never imports a sample.


### First control-flow holdout results

Commit 519b0ed recorded both sets of predictions before fetching the reference files. The [starting report](holdout-before.json) and [candidate report](holdout-candidate.json) share the same manifest and expected positions. Every matched observation was retained. The comparison uses the same scoring code for both versions. Independent labels here mean third-party synthetic test expectations, with no end-user code or production vulnerability estimates.

| Scope | Projects | Before matched / extra / missed | Candidate matched / extra / missed |
| --- | ---: | ---: | ---: |
| PyCG context managers | 12 | 13 / 1 / 33 | 36 / 0 / 10 |
| PyCG exceptions | 17 | 32 / 4 / 7 | 32 / 4 / 7 |
| PyCG matching | 14 | 16 / 4 / 10 | 16 / 2 / 10 |
| PyCG comprehensions | 13 | 19 / 3 / 1 | 19 / 3 / 1 |
| PyCG tuples | 7 | 9 / 1 / 0 | 9 / 1 / 0 |
| Pysa exact issue positions | 15 | 12 / 3 / 2 | 12 / 3 / 2 |

PyCG named local edges improved from 89 to 112 of 140. Extra edges fell from 13 to 10. These totals exclude 38 out-of-scope edges. Two projects without eligible expected edges remain in the denominator for extra calls. Pysa direct arguments stayed at 9 TP, 6 FP, 1 FN and 24 TN. All three proposed Pysa caller paths matched the upstream source, caller and sink. Do not combine argument, issue and call-edge counts.

Reproduce the candidate at 519b0ed with `python -B datasets/unseen.py --holdout --cache tmp/holdout.json --seal datasets/holdout-candidate-seal.json --check datasets/holdout-candidate.json`. The first-run cache comprises 78 source objects and 78 label files, with duplicate graph objects stored once. The original engine can be imported from a local Git archive of the 0e45e49 `llm_sast` directory with the same harness. The new cases have now been reviewed.


### Context library follow-up

On the reviewed split, the [resource model](holdout-resources.json) matches 41 of the 46 eligible context-manager edges with zero extra edges, up from 36. The other four groups and Pysa results are unchanged. Across all five groups that gives 117 matches, 10 extras and 23 misses. No local edge or Pysa observation that matched on the first pass was lost. This is a repeat measurement after reading the labels.

Run `python -B datasets/unseen.py --holdout --cache tmp/holdout.json --check datasets/holdout-resources.json`. The integrity tests compare the new reference against the frozen first report. Dynamic stack registration, reassignment of external factories and exception handling inside callbacks can still be imprecise.
