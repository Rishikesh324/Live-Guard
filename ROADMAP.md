# Roadmap

## Live Guard 2.0

Version 2.0 covers Python control flow, local dispatch, mutable object state, context-manager cleanup and endpoint-aware regression testing. See the [changelog](CHANGELOG.md), [analysis scope](docs/analysis.md) and [verification policy](datasets/BLIND.md#current-release-policy).

## Priorities for the next cycle

| Area | Next step | Evidence required |
| --- | --- | --- |
| Independent evaluation | Select disjoint projects and freeze predictions before inspecting labels. | Publish the selection criteria, matched observations, misses and extras separately from reviewed fixtures. |
| Precision | Investigate ambiguous receivers and external constructors. | Include both safe and unsafe controls and retain verified endpoints. |
| Python protocols | Extend support for generator-based managers and callbacks registered during cleanup. | Compare against isolated Python behavior and measure bounded analysis costs. |
| Editor performance | Profile larger workspaces and cancellation during rapid edits. | Report workload sizes, latency distributions and incomplete scans on the same inputs. |

## Maintenance

Run the verification workflow for proposed changes, version tags and scheduled checks. Review failures individually. Keep raw predictions, historical baselines and the [retention reference](datasets/pysa-retention.json) separate. Report security issues through the [private disclosure process](SECURITY.md#reporting-issues).

[Development history](docs/development.md) · [Benchmark history](docs/benchmarks.md) · [Contributing](CONTRIBUTING.md)
