# Contributing to Silver Scan

Thank you for helping with Silver Scan. This page explains how to set up the project, run the checks, and send a pull request.

## Set up

You need Docker with Compose v2, `make`, Git, and Python 3 for the tests.

1. Fork the repository, then clone your fork.

   ```bash
   git clone https://github.com/YOUR_USERNAME/silver-scans.git
   cd silver-scans
   ```

2. Create `.env` and generate local secrets.

   ```bash
   make setup
   ```

3. Start the stack.

   ```bash
   make up
   ```

4. Read the logs of a service.

   ```bash
   make logs s=api
   ```

Run `make help` to list every target.

## Run the checks

The tests need no Docker. CI uses Python 3.12, `pytest==9.2.0`, and `pytest-asyncio==1.5.0`. The app and Living Intel pin different versions of some packages, such as `redis`, so install them in two separate virtual environments.

1. Install the app packages and run the app tests.

   ```bash
   pip install -r requirements.txt -r requirements-dev.txt
   python3 -m pytest app -q
   ```

2. In a second environment, install the Living Intel packages and run its tests.

   ```bash
   pip install -r living_intel/requirements.txt pytest==9.2.0 pytest-asyncio==1.5.0
   python3 -m pytest living_intel -q
   ```

Run these commands before you open a pull request.

* `make test` runs `pytest` on `app` and `living_intel` in one environment. Use it only when that environment has both sets of packages.
* `make lint` runs `ruff` and reports real errors only. CI uses `ruff==0.4.4`, which you install with `pip install ruff==0.4.4`.
* `make security` runs `bandit`, `pip-audit`, and the secret and privacy check. It skips a tool that is not installed.

The tests live next to the code in files named `app/test_*.py` and `living_intel/test_*.py`. To run one file, use `python3 -m pytest app/test_dashboard.py -q`.

When you add a feature or fix a bug, add a test in the matching `test_*.py` file. Security changes need a test that proves the bad input is refused.

## Write code

* Follow PEP 8.
* Use type hints.
* Write docstrings for public functions.
* Keep functions small and focused.
* Never commit secrets. Keep them in `.env`, which Git ignores.

## Write documentation

* Update the matching file in `docs/` when behavior changes.
* Check that every command, file, setting, and port you mention exists in the repository.
* Keep pages short and use examples for new features.

## Send a pull request

1. Create a branch from `main`.

   ```bash
   git checkout -b my-change
   ```

2. Make your change and run the checks above.
3. Commit with a message that says what changed and why.
4. Push the branch to your fork.
5. Open a pull request against `main`. Describe the change, link related issues, and list the checks you ran.

## Report a bug

Open an issue on GitHub and include the following details.

* What you did and what you expected.
* What happened instead.
* Your operating system and Docker version.
* Relevant lines from `make logs` or `make errors`. Remove secrets and API keys first.

## How CI runs

GitHub Actions runs only the checks that your change needs.

* A change to Markdown files, `docs/`, `LICENSE`, `minimal/`, `ui/poster/`, or `.png` and `.webp` images starts no test run.
* A change under `app/`, `scripts/`, `rules/`, or the requirements files runs the app tests and the lint check. A change under `living_intel/` runs the Living Intel tests. A change under `ui/` runs the JavaScript syntax check with `node --check`.
* A new push to the same branch or pull request cancels the run that is still going.
* The test jobs use Python 3.12 and restore the pip download cache, so repeat runs are faster.
* The Trivy scan runs only when dependency files or Dockerfiles change, and every Monday. It caches the vulnerability database.
* The secret scan runs on every push, including docs only changes. Pull requests run it only when they come from a fork.
* To skip CI for one commit, put `[skip ci]` in the commit message.

## Report a security problem

Do not open a public issue. Follow the steps in [Security policy](SECURITY.md).

## License

By contributing, you agree that your contributions use the MIT License.
