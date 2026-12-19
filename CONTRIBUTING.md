# Contributing to Live Guard

## Set up a checkout

Use Python 3.11 or later, Node.js and desktop VS Code. From the repository root, create an isolated environment.

```sh
python -m venv .venv
```

Activate it with `source .venv/bin/activate` on macOS or Linux, or `.venv\Scripts\Activate.ps1` in PowerShell. Then run the following commands.

```sh
python -m pip install -r requirements.txt
python -B -m pytest -q tests
python -B tools/validate.py
```

The scanner and installed extension use the standard library. The requirements file adds test and dashboard dependencies. Run `python run.py` for the optional local dashboard or `python -B live_guard.py` for the browser editor service. Keep these services on loopback.

## Make a change

- Start from `main` and work on a topic branch. Include a failing regression test when fixing a bug.
- For detection changes, add a positive case and a nearby safe control. Assert rule IDs, locations and flow details where relevant. Use fictional data and never execute scan fixtures.
- For editor changes, exercise incomplete syntax, document edits and the exported report. Run `python -B vscode/build.py` after changing packaged files. Include the rebuilt `LiveGuard.vsix` so the offline installer stays in sync.
- Keep personal paths, local reports, credentials and private datasets out of commits. Use [private disclosure](SECURITY.md#reporting-issues) for security issues.

## Verify a pull request

```sh
python -B tools/validate.py
python -B vscode/verify.py
git diff --check
```

The desktop test uses a temporary profile. On Linux it needs a display or `xvfb-run -a`. With the [complete local fixture cache](datasets/README.md#offline-verification), run `python -B tools/validate.py --cache-dir tmp --release-checks`. CI fetches pinned public inputs. Explain changed findings and provide before-and-after measurements for performance work.

See [publishing](PUBLISHING.md) for tag and artifact checks. Windows convenience launchers live in [scripts/windows](scripts/windows).
