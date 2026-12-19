# Releasing Live Guard

The GitHub release includes the verified VSIX and a SHA-256 checksum. Marketplace submission is a separate, manual step.

## Candidate verification

The 2.0.0 candidate uses [location-based Pysa evaluation with mandatory endpoint retention](datasets/BLIND.md#current-release-policy). The release check protects previously matched direct arguments, issue positions, exact caller paths and both endpoints of supported flows. A new match cannot compensate for a lost one. The original CodeQL checks still apply.

Run `python -B datasets/compare.py --release --guard --cache-dir tmp` to reproduce the project comparison. Both options require a live replay of all three cohorts. The first checks per-group error budgets. The second rejects newly incorrect individual observations relative to 8fa2008. The combined command runs both on the same predictions. Missing evidence, changed inputs or stale predictions block release. The historical `--raw` modes are diagnostics only.

With complete local fixture caches, `python -B tools/validate.py --cache-dir tmp --release-checks` runs the routine local checks, reproduces the datasets, verifies installed dependencies, checks the reserved graphs and runs the combined project comparison. Omitting `--cache-dir` with `--release-checks` selects the repository's `tmp` directory. Missing cache entries fail validation. Run the desktop integration and dependency audit separately. See [cache requirements](datasets/README.md#offline-verification).

Keep the Python package and extension versions aligned. Run `python -B tools/validate.py`, `python -B datasets/check_sdk.py` and `python -B datasets/independent.py --check datasets/expected-v2.json`. Confirm all jobs in Verify Live Guard passed for the candidate commit, including the desktop integration test and dependency audit. Confirm the merged commit on `main` is green before creating a tag.

## GitHub release

1. Keep the extension and engine version in sync. Add `docs/releases/<version>.md` with installation steps, user-visible changes and limitations.
2. Run `python -B vscode/build.py`, `python -B vscode/verify.py` and `python -B tools/release_assets.py v2.0.0`, substituting the target version. Check `dist/SHA256SUMS` against the tested VSIX.
3. After the reviewed commit passes CI on `main`, tag its exact SHA with `v<version>`. Push just that tag. Never move a published tag.
4. The tag workflow verifies all jobs, the reserved graph comparison, main-branch ancestry, package metadata and checksum. The publish job uploads `LiveGuard.vsix` and `SHA256SUMS` with the release notes. Verify the public download against the local checksum before announcing it.

## VS Code Marketplace

Only the publisher should perform the following steps. Use the manual upload route with an account authorized to manage the listing.

## 1. Check the package and account

The repository's installable file is **LiveGuard.vsix**. Version **2.0.0** uses publisher ID **nandipati-rishikesh-reddy** and extension ID **live-guard-python-llm**, taken from the project's previous Marketplace build. A package containing this ID does not establish ownership of the publisher.

1. Sign in at [Manage publishers and extensions](https://marketplace.visualstudio.com/manage).
2. If **nandipati-rishikesh-reddy** appears in your publisher list, select it. Otherwise use **Create publisher**, enter your display name and an available publisher ID, and complete the form. Copy the exact ID. The visible display name and the publisher ID serve different purposes.
3. If you manage the listed ID, use the supplied **LiveGuard.vsix**. If your publisher ID differs, open the repository in VS Code, edit `publisher` in `vscode/package.json`, save it, then run `python vscode/build.py` from the repository root. This rebuilds **LiveGuard.vsix**. Keep the correct ID in source control for future updates.
4. If the extension ID is already in use, first check whether it belongs to an existing listing you own. Use the update route for that listing. For a new listing, choose an available lowercase hyphenated `name` in the same file and rebuild. Changes to the publisher/name pair create a different installation identity.

## 2. Install the exact file you will upload

1. In desktop VS Code select **Profiles → Create a Temporary Profile** from the Command Palette, or use a separate test profile.
2. Open Extensions with **Ctrl+Shift+X**. In its **…** menu select **Install from VSIX** and select **LiveGuard.vsix**. Confirm that the installed version is **2.0.0**.
3. Open the repository's `sample_projects/vulnerable_app` folder in that profile and open a Python file. The fixture is intended for static inspection. Open the shield, select a finding and follow its line reference.
4. Run **Live Guard: Export Project Security Report**, select HTML, save the report and open it. Repeat with JSON if desired. If Python is missing, choose **Preferences: Open User Settings**, find **Live Guard: Python** and enter the full path to Python 3.11 or later.
5. For an automated check, run `python vscode/verify.py` from the repository root. If you built an alternate file, pass its path as the argument. The verifier uses a separate profile.

## 3. Create the listing

1. Return to your publisher in [Marketplace management](https://marketplace.visualstudio.com/manage).
2. Select **New extension → Visual Studio Code**. Choose the exact VSIX you tested. Check the publisher, display name and version, then select **Upload** or the confirmation button shown.
3. Wait for validation to finish in the dashboard. If validation fails, open its details, address the indicated issue in source, rebuild the package and test it again. A GitHub push alone does not publish a Marketplace listing.
4. Open the public listing from the dashboard. With the supplied IDs, the expected address is [the Live Guard listing](https://marketplace.visualstudio.com/items?itemName=nandipati-rishikesh-reddy.live-guard-python-llm). It becomes usable after Microsoft accepts the listing.
5. Search for the full extension ID in a fresh VS Code profile and select **Install**. Open a local Python file to confirm the public version activates.

## 4. Publish an update

Keep the same publisher and extension IDs. Increase `version` in `vscode/package.json` (for example, from `2.0.0` to `2.0.1`), update the user-facing README where appropriate, run the tests and rebuild the VSIX. In Marketplace management, use the existing listing's **Update** action and upload the higher version. Verify the published version in VS Code.

[Microsoft's extension publishing documentation](https://code.visualstudio.com/api/working-with-extensions/publishing-extension)
