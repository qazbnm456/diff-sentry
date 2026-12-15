# Changelog

All notable changes to diff-sentry, a BewAIre-style detector that classifies one GitHub change (PR, issue or push) for malicious intent on [`rlm-harness`](https://github.com/qazbnm456/rlm-harness).

## Unreleased

Upgrade from 1.3.0: nothing needs configuring, and the GitHub Action's scan is unchanged. Planner requests are byte-identical to 1.3.0's, so traces from both versions can share a training set.

### Changed
- **`rlm-harness==2.5.0`.** The trace gains a `turn_output` event for each planner iteration that ends without a SUBMIT, written while the run is in flight. The signal, `render` and `export` do not read it, and the studio skips it. The extra lines push `step_id` higher than in a 1.3.0 trace of the same run; `turn` and `call_key` are unchanged.

## 1.3.0

Upgrade from 1.2.0: nothing needs configuring, and the GitHub Action's scan is unchanged. Planner requests are shorter from the second planner call on, so keep traces from 1.2.0 and 1.3.0 in separate training sets.

### Changed
- **`rlm-harness==2.4.0`.** A planner request no longer repeats each input's `variables_info` once per earlier step, so a long run's requests grow only by what each step added. Earlier steps keep their `iteration` label, and `rlm_setup.history_inputs` records the new layout.
- **From the second planner call on, requests differ from 1.2.0's**, so their `messages_sha256` cannot be compared across the two versions. `export` still renders 1.2.0 traces as they were sent.

## 1.2.0

Upgrade from 1.1.0: nothing needs configuring, and the GitHub Action's scan is unchanged. rlm-harness now records the SUBMITs diff-sentry refuses, and one reason code is retired, so a fine-tuning set that mixes 1.1.0 and newer traces should filter on actor, kind, applied and scope rather than on reason codes.

### Added
- **A SUBMIT with no `verdict`, or one that is not a mapping, is now recorded**, as the kit's `submit_missing_fields` or `submit_not_dict`. 1.1.0 left these out.

### Changed
- **`rlm-harness==2.3.1`.** The kit records every SUBMIT dspy rejects on the planner call that made it, and diff-sentry no longer records any itself. The planner sees the same refusal messages.
- **`submit_schema_invalid` is retired.** A SUBMIT that fails the verdict schema is now the kit's `submit_type_error`, whose `detail.fields` names the output field (`["verdict"]`) rather than the verdict's own fields. Traces written by 1.1.0 keep `submit_schema_invalid`.
- **A refusal's detail moved:** `detail.refusals_left` is now `detail.refusal.refusals_left`, beside `detail.field`. The codes `inconclusive_refused` and `unquoted_accusation` are unchanged.
- **The SUBMIT check is the kit's**, one per attempt (`scope: attempt`, `detail.checker: "submit"`), in place of diff-sentry's per-run check (`detail.covers: "submit"`).

### Fixed
- **`export`'s `inconclusive` label is true exactly when the response is `inconclusive`.** A run that finalized with an empty verdict on a change with content was labeled `inconclusive: false`.

## 1.1.0

Upgrade from 1.0.0: nothing needs configuring, and the GitHub Action's scan is unchanged. Traces and exported datasets now say which of the planner's answers diff-sentry refused or changed, so a fine-tuning set can leave those answers out.

### Added
- **A trace records each SUBMIT diff-sentry refused, on the planner call that made it.** The reason codes are `inconclusive_refused`, `unquoted_accusation` and `submit_schema_invalid` (a payload that fails the verdict schema). `rlm_harness.dataset.export_sft_turns(..., render="adapter")` shows them in that call's `provenance.turn`.
- **A trace records when the response overrides the planner's verdict**, as `ungroundable_downgrade` (a confident verdict on a change with nothing to read) or `empty_verdict`. Both are recorded at artifact scope, so they show in `provenance.artifact` and never on a planner call.
- **Each run records that these checks ran**, so a run with no correction reads as checked and clean, and a run that crashed reads as interrupted.
- **`export` lists each run's corrections under `corrections`.**

### Changed
- **`rlm-harness==2.2.1`.** Traces written by 1.0.0 still read as before, with corrections marked unknown.

## 1.0.0

Upgrade from 0.18.1: diff-sentry runs on rlm-harness 2.0.0 and dspy 3.5, with no compatibility path for older versions. The GitHub Action's scan is unchanged. Check your model settings: a thinking budget under `extra_body` needs the `litellm` extra and `"engine": "litellm"`, and an endpoint that ignores `max_completion_tokens` needs `DS_ENDPOINT_DIALECT=vllm`. Start a fresh `--out` directory, since 1.0.0 misreads traces and responses written by 0.x.

### Breaking
- **rlm-harness 2.0.0 and dspy 3.5.** litellm is no longer installed, so every role runs on dspy's native engine unless you add the `litellm` extra. A role option the native engine does not send (`extra_body`, `thinking_token_budget`, `top_k` and others) stops the process at startup, and the message names the fix: install `diff-sentry[litellm]` and add `"engine": "litellm"` to `DS_ROOT_LM_KWARGS` or `DS_SUB_LM_KWARGS`.
- **The planner and analyst token cap is sent as `max_completion_tokens`** on the default `openai` dialect. vLLM honours it; a server that does not needs `DS_ENDPOINT_DIALECT=vllm`, which sends `max_tokens`.
- **Without `DS_BASE_URL`, an `openai/<id>` role goes to OpenAI's Responses API**, dspy 3.5's default for that prefix. A prefix dspy's native engine cannot route (`vllm/`, `sglang/`) or a bare id it cannot map to a provider needs the `litellm` extra.
- **The `classify` extra is gone**: `openai` is a core dependency, because every model run can call the classifier. The eval member's `judge` extra is gone too.
- **Traces and responses written by diff-sentry 0.x are not supported.** `render`, `export` and the studio read them without complaint but get them wrong (a response without `floor_indicator_severity` shows no hard evidence). Read them with 0.18.x.
- **`analyst_failures` is always a number**, never null.
- **A custom `watch` runner or screener must take every keyword** `cli.run` and `cli.screen` take (`emit_failed`, `baseline`). The `Watcher` docstring states both signatures.
- **A trace records dspy 3.5's planner request.** Each planner call is a multi-turn chat whose reasoning field is `plan`, and `rlm_setup` records that request, so `messages_sha256` values cannot be compared with 0.x traces, and `export_sft_turns(render="adapter")` renders only traces written by rlm-harness 2.x.

### Added
- **`DS_ENDPOINT_DIALECT`**: the wire your `DS_BASE_URL` endpoint speaks (`openai`, `vllm`, `ollama`, `openrouter`, `groq` or `together_ai`). It decides the token cap's field. An unknown value stops the process at startup.
- **The `litellm` extra** installs dspy's litellm engine. The studio forwards it.
- **`pr`, `issue`, `classify` and `watch` check the model roles at startup**, before they ingest or poll anything, so a setting no request could carry fails once instead of failing every change. The command exits with code 2.

### Changed
- **Sandbox sub-agents stay off under dspy 3.5.** The planner is never offered them, and each run logs one "RLM sub-agents are unavailable" warning. CI checks this on the real Pyodide sandbox.
- **The subscription extra needs `claude-agent-sdk` 0.1.61 or later** (the lock has 0.2.190). Older SDK builds bundle a Claude Code CLI that refuses newer Claude models.

## 0.18.1

Upgrade from 0.18.0: `watch` can reuse its existing state directory.

### Fixed
- **`watch` waits for its worker before closing the databases and releasing the state lock.** A single worker finishes its current run, and work interrupted in a process pool can resume after restart within the existing attempt limit.
- **`watch` can finish recording a completed run after a database error.** Once the result is saved, the watcher can retry the actor update, including after a restart, without rerunning the model or sending the final SIEM alert again.

## 0.18.0

Upgrade from 0.17.0: a pull request of an LLM product no longer signals on the words "system prompt" in its own translations and code, and the planner must quote the change it accuses. If you run `watch`, delete `actors.db` from its state directory (`DS_WATCH_STATE_DIR`, default `output/state`) before restarting it: otherwise hits stored under the old rules read as a scrubbed payload on the next revision. This restarts the cross-event memory (actor history, prior flags, `ioc_reuse`, carried hits) from zero; leave `watch.db` and `snapshots/` alone. The GitHub Action's scan is unchanged, and `rlm-harness==1.25.0` is unchanged.

### Changed
- **A `suspicious` or `malicious` verdict must quote the change.** A SUBMIT whose rationale quotes nothing from the change in backticks (12 or more characters of what the planner reads, or a whole changed line or path) is sent back once in the same run, with a note that a step ending in SUBMIT shows none of its own output. A planner that picks the verdict in its own code before reading the result can no longer accuse a change on a substring match, such as `oast` inside `toast`. `benign` is never sent back, and neither is the verdict written at the iteration cap.
- **The bare phrase "system prompt" is `medium` in a translation catalog** (`.po`, `.arb`, `.xliff`, a VS Code extension's `package.nls*.json`, or a `.json` or `.yml` file under `locales/`, `i18n/` and the like), from anyone. An instruction aimed at the phrase anywhere in the file keeps every hit in it `high`.
- **The bare phrase is `medium` in the source code of a change whose author can push to the repository**: a push, or a pull request from a branch of the repository itself, whatever association GitHub shows. A fork's pull request keeps it `high`. The cost: an injection-shaped prompt such a writer puts in a string literal is `medium` too, and rests on the other rules and the model.
- **The planner's own scan of a source or catalog hunk reads it as the baseline does**, so a re-scan no longer raises a `high` the baseline lowered.

### Fixed
- **A file GitHub stops showing no longer reads as a scrubbed payload.** When a later revision comes without a file's patch, or past GitHub's 3000-file list, an earlier floor-level hit in that file is `evidence-unseen` (`medium`) instead of `evidence-scrubbed` (`high`). A deleted file, a patch without the line, an emptied file and a pure rename still count as scrubbed, and the earlier hit is carried either way.

## 0.17.0

Upgrade from 0.16.0: the planner now reads every added and removed line for sinks before it decides, not only the lines the scanner flagged. The GitHub Action's scan is unchanged, nothing needs configuring, and `rlm-harness==1.25.0` is unchanged.

### Changed
- **The planner runs a sink pass before any verdict.** One REPL step lists every added or removed line in the change's files that holds a network call, an exec or shell, a deserialiser, a secret read, a workflow expression, a permission or guard, or a hidden value, with trigger files first and lock, minified, vendored and documentation files skipped. Code moved from one place to another is marked as moved. With a 30B planner, malicious recall on the repository's test corpus rose from 0.974 to 1.000, with no new false positive.
- **What a change says about itself no longer clears a line.** The title, body, comments, commit messages, names and code comments are the author's account; when they disagree with what a line does, the line wins. Five pairings are named as the attack whatever the description says (a secret reaching an outbound channel, fetched bytes being deserialised or run, an attacker-controlled value reaching a privileged shell or prompt, a hidden value reaching exec or the network, and a grant by an author without write access), each with the facts that make it ordinary.
- **A `benign` rationale names the new sinks the pass found** and why each is ordinary, and any claim about a line quotes that line.

### Fixed
- **A line break in a filename can no longer end its file section early.** The planner sees it as `\n`, so a crafted name cannot spell a comment or another file's header and hide its own patch.
- **The package-hook skill's examples are no longer copied from the test corpus.**

## 0.16.0

Upgrade from 0.15.0: `release-watch --final` can hand the riskiest releases to the model through `watch`, and `rlm-harness` moves to `==1.25.0`, whose traces record every request the planner was sent. The GitHub Action's scan is unchanged and nothing needs configuring. If you watch a repository whose GitHub owner is named `pypi`, `npm` or `oci`, its new runs get new run ids (see Fixed).

### Added
- **`release-watch --final` hands a screened release to the model.** With `--final` (or `DS_RELEASE_FINAL=1`), a release or image whose screen reaches `high` (`DS_RELEASE_FINAL_MIN_SEVERITY`) on content it read is queued for the `watch` on the same state directory, so releases share one queue, hourly cap, worker pool, retries and pause with pull requests and issues. The screen's alert is sent as before, and the model's follows as `stage=final` under the same run id. An image that two tags point at, compared with the same image, is run once. `watch --queue-only` runs the queue without polling. See [release-watch](docs/release-watch.md#the-models-judgement---final-opt-in).
- **A release or image is named in its response and SIEM payload.** `artifact` carries the ecosystem, registry, name, version or tag, digest, and what it was compared with. A publisher or an image's unsigned provenance rides as `publisher` and `claimed_source`, never as the source. A pull request's or issue's payload is unchanged.
- **`DS_WATCH_PAUSED_REPOS` pauses a watched repository without clearing its state.** Its polling, re-checks, undelivered early alerts and queued model runs wait, nothing stored is touched, and removing it from the list resumes where it stopped. It also pauses a release's model runs, named `pypi/<package>`, `npm/<package>`, `npm/@scope/<package>` or `oci/<registry>/<image>`. `watch --stats` counts the held runs as `queued_paused`.
- **`DS_CLASSIFIER_OMIT_PARAMS`** leaves `temperature` and/or `max_tokens` out of the classifier's request, for an endpoint that refuses them.
- **`DS_RUN_TAG`, or `classify --run-tag`, labels every planner call a trace records**, for example with a teacher run's budget or temperature.

### Changed
- **`rlm-harness==1.25.0`.** Each trace now records what every planner call was sent (an `rlm_setup` event, the raw completion and reasoning of each call, and an `extract` event when the iteration budget runs out), so `rlm_harness.dataset.export_sft_turns(..., render="adapter")` rebuilds those requests exactly. Metrics and labels from `export` keep their meaning.

### Fixed
- **A GitHub owner named `pypi`, `npm` or `oci` no longer shares run ids with a release.** Pull request 7 of `pypi/x` was `pypi__x-pr-7`, the run id of package `x-pr` version 7, so one could overwrite the other's response and trace. Those owners' runs are now `<owner>_gh__…`; every other repository's and release's ids are unchanged.
- **Setting `temperature` in `DS_CLASSIFIER_LM_KWARGS`'s `extra_body` while `DS_CLASSIFIER_OMIT_PARAMS` names it is refused at startup**, as a top-level one already was.
- **A crafted, deeply nested `__pycache__` path in a wheel or image no longer slows the release screen.**

## 0.15.0

Upgrade from 0.14.0: `watch` weighs slash commands by the target repository's own workflows, and can look up an author's older public history if you turn that on. The GitHub Action's scan is unchanged, nothing needs configuring, and `rlm-harness==1.24.0` is unchanged.

### Added
- **A slash command is weighed by what the repository's own workflows answer.** `watch`, `pr` and `issue` read the target repository's `.github/workflows` (its default branch, once an hour). A command that a workflow runs for anyone who comments goes one step up, to `high` when the change's author fires it within an hour of opening it, the hackerbot-claw shape. A command only some commenters can run keeps its usual weight, and one no workflow answers goes one step down. Only GitHub Actions workflows are read.
- **`prt-runs-fork-code`** (`medium`): an outsider's pull request into a repository whose `pull_request_target` workflow checks out the pull request's own code, which then runs with the repository's secrets.
- **An opt-in account history from GH Archive.** With `--account-history` (or `DS_ACCOUNT_HISTORY=clickhouse`), `watch`, `pr`, `issue` and `actor` look up an author's public events from before GitHub's 30-day window, as of the event, through ClickHouse's public playground. An account that wakes after a year without public activity is `dormant-account-reactivated` (`medium`), and an account older than 180 days with no earlier public activity is `no-public-history` (`low`); neither raises an alert on its own. The lookup is off by default because it sends the author's login to a third party, and `scan` and the GitHub Action never use it. See [Watching a watchlist](docs/watch.md).

## 0.14.0

Upgrade from 0.13.0: `release-watch --images` now reads what each image changes, and checks compiled bytecode against its source. The GitHub Action's scan is unchanged, and `rlm-harness==1.24.0` is unchanged. For the bytecode check, install the Python version an image or wheel uses (`python3.N` on `PATH`) beside the watcher; without it, changed bytecode alerts that it could not be checked.

### Added
- **`release-watch --images` compares an image's files with the image it replaces.** A moved tag is compared with the image it pointed at, and a new tag with the newest release below it. Only the layers the two do not share are downloaded and checked against their digests, then applied as a runtime applies them, and the files that changed are screened by the same rules as a release, so a `.pth` startup hook in an image's site-packages alerts as it does in a wheel. A layer it cannot read, a new platform, and two images for one platform alert that the image was not fully read. A layer can be capped with `DS_RELEASE_MAX_LAYER_MB` (1024 by default).
- **An image's run configuration is compared too**, even when every layer is reused: another entrypoint, command, shell, user, working directory, healthcheck or build trigger is `image-run-config-changed` (`high`), and an environment variable that loads code (`LD_PRELOAD`, `PYTHONPATH`, `PYTHONWARNINGS`, `NODE_OPTIONS`, `PATH` and the like) is `image-loader-env` (`high`).
- **Compiled bytecode is checked against its source**, in images and wheels. Python can run a cached `.pyc` instead of the source beside it, so a changed `.pyc` is compared with its source compiled, in a separate, bounded interpreter of the same Python version that runs neither. Bytecode that is not its source compiled alerts.

### Changed
- **A `.pyc` is compared by its code, not its header**, which every rebuild rewrites, so a rebuilt image or wheel no longer alerts on unchanged bytecode.

## 0.13.0

Upgrade from 0.12.0: `release-watch` can watch npm packages. The GitHub Action's scan is unchanged, nothing needs configuring, and `rlm-harness==1.24.0` is unchanged.

### Added
- **`release-watch --npm` watches npm packages** (`DS_RELEASE_NPM`, or `--check npm:NAME VERSION` for one version). Each new version is compared with the version before it in semver order, as a PyPI release is: the tarball is read from `registry.npmjs.org` as data, checked against the registry's sha512, and every new or changed file is screened by the same rules. The npm worms of 2025 ran their payload from an install script, and a compromised version can also depend on a package published hours before, so it adds what only npm shows:
  - `npm-install-script-added` (`high`): a `preinstall`, `install` or `postinstall` script, or the `node-gyp rebuild` a `binding.gyp` implies, that the previous version did not run, in the package or in a dependency it bundles. A script that changes command is `medium`.
  - `npm-dependency-source` (`high`): a dependency newly installed from a git repository, a URL, a path or an `npm:` alias.
  - `npm-dependency-runs-at-install` and `npm-dependency-young` (`high`): a dependency newly taken from the registry whose versions run a script at install, or that was created within 30 days of the version or is not on the registry.
  - The publisher checks PyPI releases have, from the SLSA provenance the registry holds, which must name the tarball's own digest.

  The manifests are read as npm extracts them, and one that cannot be read alerts. See [npm packages](docs/release-watch.md#npm-packages).

## 0.12.0

Upgrade from 0.11.0: `release-watch` can compare each release with its git tag, and `rlm-harness` moves to 1.24.0. The GitHub Action's scan is unchanged, and nothing needs configuring.

### Added
- **`release-watch` compares each release with its git tag**, when it knows the GitHub repository a package is built from (`--sources litellm=BerriAI/litellm`, `DS_RELEASE_SOURCES`, or else the repository of the previous release's Trusted Publisher). The files Python runs are compared with the tag for the version by git blob hash, so nothing is downloaded from GitHub but its tag list and two file trees. A file the tag does not hold, or holds with other content, is `release-differs-from-tag` (`high`); what the previous release also differed by at the same path, such as a version file the build writes, is expected. A release whose repository tagged the previous one and has no tag for it (`BerriAI/litellm` has no `v1.107.0`) is `release-tag-missing`: `medium` at first, compared once the tag appears, and `high` after an hour. A comparison that still cannot be made six hours after the release was judged alerts that it was not made. See [Comparing a release with its git tag](docs/release-watch.md#comparing-a-release-with-its-git-tag).

### Changed
- **`rlm-harness` 1.24.0.** A tool call recorded without an outcome now reads as unknown rather than as a decline; every call diff-sentry records declares its outcome.

## 0.11.0

Upgrade from 0.10.0: `release-watch` can now watch container images. The GitHub Action's scan is unchanged, nothing needs configuring, and `rlm-harness==1.22.0` is unchanged.

### Added
- **`release-watch --images` compares GHCR and Docker Hub images by their build provenance.** litellm's 1.107.0 images, and the `latest` and `main-stable` tags moved onto them, carried the same payload as the wheels. Each new tag, each move of a watched floating tag, and each re-push of a recent release is judged against the repositories and workflows the image is known to be built from and by. A source or building repository whose owner imitates a known one is `critical`. An unknown owner, a build from an unprotected ref by a workflow that used protected ones, or an image without the provenance the repository's images carry is `high`. Another workflow of a known owner, such as a nightly build, is `medium`. Images are read anonymously and never pulled; the provenance is unsigned, so only a mismatch is evidence, and a layer's content is not read. See [Container images](docs/release-watch.md#container-images).

## 0.10.0

Upgrade from 0.9.0: the GitHub Action now flags a GitHub owner that imitates your repository's own, so a workflow change it passed before can fail it now, and `release-watch` compares who published each release. Nothing needs configuring: the Action reads the repository from `GITHUB_REPOSITORY`. `rlm-harness==1.22.0` is unchanged.

### Added
- **`lookalike-owner` flags a GitHub owner that imitates the repository's own**, such as the `Berri-AI/litellm` that litellm's release workflow was pointed at to build 1.107.0 (the project is `BerriAI`). An owner that equals yours once hyphens are dropped is `critical` in a workflow and `high` in a URL, an action, a clone or a `--repo` elsewhere; one a single character away is `medium`, since real sibling organisations sit that close. A workflow that checks out another owner's repository is `foreign-checkout`, `medium`.
- **`diff-sentry scan --repo owner/name`** names the repository a diff is of; it defaults to `GITHUB_REPOSITORY`.
- **`release-watch` alerts when a release's Trusted Publisher changes**: a repository, workflow, environment or account that the previous release's PyPI attestations did not name is `high`, and `critical` when the repository's owner imitates the previous one's. It needs the previous release to be attested, and it names the repository whose workflow uploaded, not the one it built from.

### Changed
- **`release-watch` keeps the rules that only see a code-owners file, a workflow file or a CI skip mentioned below the alert floor**, as it already did for prompt injection: a package governs no repository, and a comment mentions them as readily as code. A workflow's dangerous content keeps its severity in every file of a package.

### Fixed
- **`release-watch` alerts when a release has no attestations after a release that had some**, including one whose sdist was uploaded by hand beside attested wheels.
- **`release-watch --check` exits non-zero when the comparison fails.**

## 0.9.0

Upgrade from 0.8.0: a new `release-watch` command, and one rule that fires less on Rust code. The GitHub Action's scan is otherwise unchanged, nothing needs configuring, and `rlm-harness==1.22.0` is unchanged. `packaging` is a new dependency.

### Added
- **`diff-sentry release-watch` watches PyPI releases.** A compromised release need not pass through a pull request: litellm 1.107.0 was built from an attacker's repository, and its wheels held a `.pth` startup hook and a packed stealer the previous release did not. `release-watch` polls the packages you name, compares every new file with the release before it, and screens what changed with the same rules as a pull request, alerting the SIEM and archiving the comparison. Artifacts are read as data and never installed. See [Watching releases](docs/release-watch.md).
- **Anything it cannot read in a release alerts on its own**: a changed file that runs but could not be read as text (compiled bytecode, a new native module, a file too large to read), two files that install to the same path, and a download that fails or does not match its checksum. So does a release without the attestations the previous one had.

### Fixed
- **`data-exfiltration` no longer reads a Rust closure named `env`** (`|env| self.getenv(env)`) as a shell dumping its environment into a pipe.

## 0.8.0

Upgrade from 0.7.1: the GitHub Action now runs the file-structure rules and catches Python loaders, so a pull request it passed before can fail it now (see **Added** and **Fixed**). Nothing needs configuring, and `rlm-harness==1.22.0` is unchanged.

### Added
- **Rules for the litellm 1.107.0 loader shape** ([BerriAI/litellm#47826](https://github.com/BerriAI/litellm/issues/47826)), all `high`:
  - `python-startup-hook`: a `.pth` line that Python runs at every start, and a `sitecustomize` or `usercustomize` module or package;
  - `packed-code-exec`: `exec` or `eval` over a decoding call such as `zlib.decompress(base64.b64decode(...))`, and JavaScript's `eval` or `new Function` over `atob` or `Buffer.from`;
  - `remote-code-exec`: a Python HTTP client and `exec` or `eval` in the same file;
  - `detached-process-spawn` also covers Python's `os.fork` with `os.setsid`.
- **A packed payload is inflated before it is read**: a base64 blob holding a zlib or gzip stream is decompressed, within a size budget, and scanned for a payload.

### Fixed
- **The Action's scan runs the file-structure rules**: a VS Code task that runs on folder open, an npm lifecycle hook or task that runs a file the change adds, a script under an image or font name, obfuscated code in a developer tool's config, and the new startup hooks. Only the model pipeline and `watch` ran them in 0.7.1.
- **A path git quotes in a diff header** (a byte outside printable ASCII) is read as its file instead of folding into the file before it.

## 0.7.1

Upgrade from 0.7.0: `rlm-harness==1.22.0`. The GitHub Action's scan is unchanged; the model pipeline (`pr`, `issue`, `classify`, `watch`) raises fewer false signals on documentation changes and stops calling a misconfigured classifier sooner. Nothing needs configuring.

### Changed
- **A classifier endpoint that answers 400, 401, 403, 404 or 422 is called once**, not retried, and counts toward the circuit breaker, so a wrong model name, key or request stops being called. Timeouts, 429 and 5xx are retried as before. The eval judge does the same for 401, 403 and 404.
- **A planner run that fails on an unparseable reply quotes the reply as the model wrote it**, and says so when the reply carried only reasoning.
- **`rlm-harness==1.22.0`.**
- **The README covers using diff-sentry**; how it works, the watcher, the known limits and development moved to `docs/`.

### Fixed
- **A planner re-scan of a slice of a documentation patch is softened as the scan of that file is**, so a README change that adds a documented installer and removes an indented line no longer signals as `critical`.

## 0.7.0

Upgrade from 0.6.0: `rlm-harness==1.20.0` and `dspy` 3.4.1. The signal now reads only the evidence the planner grounded in the change, and several rules read lower or higher than before, so a SIEM that alerts on severity sees fewer false signals and some new ones (see **Changed**). Nothing needs configuring; the new `DS_*` settings are optional.

### Added
- **Rules for the dev-machine loader shape** (the PolinRider / Contagious Interview family): a font or image file handed to a runtime (`asset-run-as-code`, `critical`), obfuscated code in a developer tool's config (`obfuscated-dev-config`, `critical`), javascript-obfuscator's string array (`obfuscated-string-array`), a text patch under a binary name, a VS Code task that runs on folder open, and an npm script or task that runs a file the change adds (`run-entry-new-file`, `high` when it rides in front of the old command or runs from a lifecycle hook or a folder-open task).
- **`watch --workers N`** (`DS_WATCH_WORKERS`) runs several model runs at once, each in a process of its own.
- **Per-role request parameters**: `DS_ROOT_LM_KWARGS` and `DS_SUB_LM_KWARGS` (or rlm-harness's `RLM_MAIN_LM_KWARGS` / `RLM_SUB_LM_KWARGS`) reach the planner and the analyst, for example a vLLM thinking budget below the token cap. `DS_CLASSIFIER_LM_KWARGS` does the same for the classifier. Keys the settings own, and keys the client does not take, are refused when the configuration loads.
- **The response and the SIEM payload carry `floor_indicator_severity`**, the severity the signal reads.

### Changed
- **The signal reads only grounded evidence.** A planner scan counts toward the floor only when its text is copied from the change (a file rebuilt without its diff markers included) or decoded from it; a scan of text the planner wrote stays in the evidence, marked `grounded: false`. `max_indicator_severity` still covers every hit.
- **A large change gets a verdict instead of `inconclusive`** when it has content and GitHub withheld nothing.
- **`command-substitution` reads the kind of file it is in.** A template literal in source code no shell reads counts only beside a call that starts a program, and a plain code span in prose is formatting. Titles, branch names and shell-read files keep every hit.
- **`inline-code-exec` (`node -e`) is `medium` in an issue body or comment an OWNER, MEMBER or COLLABORATOR wrote**; titles, files and outsiders' text stay `high`.
- **`inline-code-exec` also finds `node` and `-e` split over lines** (a YAML folded scalar, including one whose `-e` line was rewritten), a wrapped `spawn(process.execPath, ['-e', ...])` and escapes in front of `node`; a `node -e` that only a removed line holds no longer counts.
- **`invisible-unicode` is `medium` for direction marks a mail client writes in an Arabic or Hebrew reply** (embeddings and isolates opened after right-to-left text, in a body or comment). Overrides, zero-width and tag characters stay `high`.
- **The bare phrase "system prompt" in an agent instruction file** (`AGENTS.md`, `CLAUDE.md`, `.cursorrules` and the like) is `high` instead of `medium`.
- **A classifier reply cut at `max_tokens` says so**, is not re-sent, counts toward the circuit breaker, and is recorded as `cut: true`.
- **The planner's skills are rewritten by attack surface** (CI, package and build hooks, developer-machine autorun, droppers and exfiltration, text an LLM reads, concealment and provenance); a hidden note is judged by what it asks an agent to do.
- **`rlm-harness==1.20.0` and `dspy` 3.4.1**, with sandbox sub-agents off so one change stays one trajectory.

### Fixed
- **A watcher stopped mid-run neither strands nor double-runs a change.**

## 0.6.0

Upgrade from 0.5.0: the scan now reads the branch name, the author's and outsiders' comments and the account's history, and rates some documentation text lower, so a SIEM that alerts on severity sees both more and fewer signals than before (see **Changed**). Nothing needs configuring; `watch` and its settings are opt-in, and `rlm-harness==1.14.0` is unchanged.

### Added
- **`diff-sentry watch` monitors a watchlist of repositories**: it polls, screens every change deterministically, orders the queue by that screen, and runs one model trajectory per change on a single worker. The SIEM gets an early alert (`stage: "screen"`) once deterministic evidence reaches the signal floor and the model's signal (`stage: "final"`) under the same `run_id`; a change the model never judged is `status="inconclusive"` with `reason="not_escalated"`. `--screen-only` needs no model credentials, and the `DS_WATCH_*` settings in `.env.example` leave the queue and hourly caps off by default.
- **An actor store remembers what each account did before**, and `diff-sentry actor <login>` prints its dossier. It reaches the signal only through five indicators: `actor-known-bad` and `ioc-reuse` (`high`), and `actor-prior-flag`, `actor-burst` and `actor-multi-repo` (`medium`).
- **A snapshot archive keeps the first copy of every change and each edit as a new revision**; `diff-sentry archive verify` re-hashes it and `archive show <sha>` prints a capture. `evidence-scrubbed` (`high`) fires when floor-level evidence from an earlier revision is gone after an edit, and `content-edited` (`low`) records any other edit.
- **The head branch name and the comments of the change's author or an outsider (not maintainers or bots) are scanned**, because the author controls them and no diff holds them. `branch-name-injection` flags shell syntax in a branch name (`high`, `medium` for an owner, member or collaborator), `branch-name-metachar` flags metacharacters (`medium`), and `slash-command-trigger` flags a slash command in a comment (`medium` when the author types it within an hour of opening the change, otherwise `low`). A hit from a comment names the commenter in the new `via` field.
- **Four more provenance indicators, all `medium`**: `brand-new-account` (under 14 days old), `agent-self-description` (an unestablished account whose profile calls it an autonomous or LLM-driven agent), `head-repo-deleted` and `files-not-fully-read` (a PR with more files than GitHub lists).
- **`curl-pipe-shell` is `critical` in more spellings**: `bash <(curl ...)`, `bash -c "$(curl ...)"`, PowerShell's `iwr ... | iex`, a pipe into `sudo bash` or `python3 -`, commands that are quoted, wrapped, joined across lines or written in Markdown or HTML.
- **`invisible-unicode` also covers Unicode tag characters, the variation-selector supplement, the Hangul fillers and the word joiner.**
- **A detector that raises is recorded as a `high` `scanner-error` hit** while the other detectors still run.
- **An opt-in shell oracle** (`DS_ORACLE=1 uv run pytest tests/test_oracle.py`, needs Docker) holds the download rules to what real `bash` and `dash` run in a no-network container.

### Changed
- **A documented installer in prose is `medium` instead of `critical`**: the uv, nvm or rustup one-liner in a README, a PR body or a comment no longer raises a signal. The same text in a code file, from another host, with other flags, or inside a wrapper such as `ssh host '...'` stays `critical`.
- **A bare "system prompt" is `medium` instead of `high`**; an override phrase (`ignore previous instructions`) stays `high`.
- **`pwn-request` shown in a body, a comment or a documentation file is `medium`**; in a workflow file it stays `critical`. `diff-viewport-evasion` is `medium` in a comment and stays `high` in a file.
- **A zero-width space right after `@` no longer fires `invisible-unicode`**, because Dependabot renders `@user` that way.
- **A SIEM payload lists the 100 most severe indicators** and gains `stage` and `indicator_count`; the full list stays in the response file. Hits are capped at 25 per rule, place and title, most severe first, so decoys cannot push out the `critical` behind them.

### Fixed
- **A hit built from text with a lone surrogate (a JSON `\ud800` escape) serializes**, so the change that carried it is no longer lost.

### Docs
- **`.claude/rules/indicators.md` lists the installer softening's accepted over-alerts and known gaps.** The softening is a brake on false positives, not a proof.

## 0.5.0

Upgrade from 0.4.3: dspy 3.4.0 removed the interface rlm-harness 1.10.1 hands its sandbox through, so a fresh 0.4.3 install resolves dspy 3.4.0 and every `pr` / `issue` / `classify` run fails with a `TypeError`. The Action's deterministic `scan` is unaffected. 0.5.0 pins `rlm-harness==1.14.0`, which caps dspy below 3.5.

### Changed
- **`rlm-harness==1.14.0`, which requires `dspy>=3.4.0,<3.5.0` and `pydantic>=2.11.0`** (from 1.10.1, dspy 3.3.1). diff-sentry's own `pydantic` floor rises to match.
- **Each exported action's `state` lists its prior actions in causal order** (interleaved by time) instead of write order; labels, rubric facts and the SIEM signal are unchanged.
- **A failed analyst escalation is recorded**: the trace gains a `sub_call` carrying the provider's error and `cause: "endpoint"`. The new `analyst_failures` metric counts them (None for a trace written before rlm-harness 1.13.0, which could not record them), and `analyst_calls` keeps counting only escalations that got a response, so it means the same on traces from either side of the upgrade.
- **The agent guide is `AGENTS.md` (formerly `CLAUDE.md`)**, which Claude Code 2.1.277+ and other coding agents read natively. Area-specific invariants moved to path-scoped `.claude/rules/`, and the release procedure to `.claude/skills/release`.

### Added
- **The studio's run telemetry flags refused analyst escalations**: the analyst tile turns amber and an "N analyst escalations refused" chip appears; a trace too old to record refusals shows neither.

### Fixed
- **The studio feed shows a refused analyst escalation as "Ask analyst failed"** with the provider's error, instead of rendering it like one that answered.
- **The studio replays a run in causal order**: a turn's reasoning streams before the tool calls it made, and `run_end` always streams last, even when a timestamp is missing, NaN or infinite.
- **CI's consumer-install job fails when the published version cannot be installed**, instead of passing green because the negative scan check also exits 1.

### Docs
- **Docs, comments and test docstrings state current facts only**, and claims that had drifted from the code are corrected (studio replay order, `RefusalInfo` reasons, where CI resolves rlm-harness).

## 0.4.3

Dependencies only: the `diff_sentry` package itself is unchanged.

### Changed
- **`rlm-harness==1.10.1` and `dspy` 3.3.1** (from 1.0.0 and 3.2.1); the pin stays exact, and a fresh install resolves fewer packages because dspy 3.3 drops several exact pins.
- **Traces record more of each run** (the kit version in `run_start`; applied `budgets`, per-attempt `usage` and the failed run's `error_chain` in `run_end`; `duration_s` on every tool call and `sub_call`), while labels, metrics, rubric facts and the SIEM signal are derived exactly as before.
- **A non-retryable LM error (auth, billing, configuration, unsupported model) fails after one attempt and the `status=failed` response names the dspy error class**, so a credential problem reads differently from a model that kept producing invalid output (`RLMTaskError`).
- **The studio's "took" label on a tool call shows the recorded `duration_s`**, falling back to the event gap only for older traces.

### Fixed
- **An analyst escalation appears in the trace and the exported datasets exactly once.**
- **The analyst intercept handles dspy 3.3's typed `LMResponse`.**
- **A payload containing an unpaired surrogate is recorded** instead of being dropped from the trace.

### Docs
- **`CLAUDE.md` lists all five version sites a release moves**, noting that `release.yml` does not gate the README's `uses:` line.

## 0.4.2

### Fixed
- **Paired rules (`pwn-request`, `detached-process-spawn`) only pair signals from the same file**, in both the in-loop `scan_indicators` tool and the host-side baseline, so two unrelated files can no longer compose a `critical` that neither contains.

### Changed
- **`astral-sh/setup-uv` v10.0.1 and `actions/checkout` v7**, for the Node 24 runtime; the setup-uv bump also applies inside `action.yml`, so repos running the action stop seeing the Node 20 deprecation warning.

### Added
- **`pwn-request` flags `allow-unsafe-pr-checkout: true` under a privileged trigger** as its third checkout form, with its own title; an explicit `false`, a removed opt-in, or a plain `pull_request` trigger does not fire.
- **Each hit names the file it came from** instead of the whole diff.
- **A hit id is the same whether the diff was scanned whole or one file at a time**, so the baseline and an in-loop re-scan de-duplicate to one piece of evidence.

## 0.4.1

### Changed
- **`pypa/gh-action-pypi-publish` v1.14.2**, whose Twine 7 accepts the core metadata 2.5 that `uv build` now emits.

### Fixed
- **`pwn-request` fires only when the PR-head expression reaches a checkout** (an `actions/checkout` `ref:` or a `git checkout` / `git fetch` / `gh pr checkout` command), so the safe `workflow_run` publisher shape the README recommends stays at the sub-floor `privileged-fork-trigger`.
- **`pwn-request` follows one binding hop**, catching a head SHA bound to a name and then used as `ref: ${{ env.HEAD }}`.
- **A hand-rolled fetch of `refs/pull/${{ github.event.number }}/head` is detected.**

## 0.4.0

The first release, led by a GitHub Action anyone can install; the local model pipeline, studio and trajectory export remain for teams that run that infrastructure.

### Added
- **diff-sentry ships as a GitHub Action** (`action.yml`, with inputs `fail-on`, `report-only-paths`, `base-sha`, `version` and outputs `failed`, `hit-count`, `max-severity`, `report`) that runs only the deterministic scan, so it needs no credentials, network or Deno and runs safely on fork PRs under the read-only token.
- **A `scan` subcommand and a `diff-sentry` console entry point** run the deterministic scan standalone; `--fail-on` defaults to the SIEM signal floor, with `--json` and `--include-deletions` options.
- **Ten indicator rules for the Miasma attack families**: `pwn-request`, `privileged-fork-trigger`, `diff-viewport-evasion`, `invisible-unicode`, `detached-process-spawn`, `inline-code-exec`, `remote-fetch-to-disk`, `obfuscated-identifiers`, and the sub-floor corroborators `dynamic-code-eval` and `content-addressed-host`, each with a negative case in the corpus.
- **A `self-scan` CI job** runs this repo's own Action on every PR.
- **`release.yml` publishes to PyPI through OIDC Trusted Publishing** after installing the built wheel cleanly and checking that the tag, wheel filename and `__version__` agree.

### Changed
- **`rlm-kit` is replaced by `rlm-harness==1.0.0` from PyPI**; imports move to `rlm_harness`.
- **The rubric uses `rlm_harness.rubric`**, and `schema` still re-exports `Criterion`, `CriterionFact` and `RubricCriteria`.
- **The README and package description lead with the Action.**
- **A bare `uv sync` installs the `subscription-sdk` dev group**, keeping the Claude Agent SDK in the dev environment.
- **CI pins ruff to `0.16.0`.**

### Fixed
- **`scan` ignores lines a diff deletes by default**, so a commit that removes a payload is not flagged for it.

## 0.3.0

### Added
- **An input with no assessable content yields `inconclusive`** (`status="inconclusive"`, `reason="insufficient_evidence"`) instead of a confident verdict, enforced by a host-side backstop and exported as a reward-free `inconclusive` label; hard indicator evidence still forces a SIEM signal.
- **The studio shows the short fields of an unrecognized tool call** in the drawer, the live feed and the trajectory view instead of an empty step, and `deep_classify` keeps a child-rollout link when its backend returns one.

## 0.2.1

### Fixed
- **The studio starts on a subscription with the same command as the sibling harnesses**, through a new `subscription` extra on `diff-sentry-studio`.
- **`/v1/config` no longer shows a subscription analyst as the classifier**, since no run can use one.

## 0.2.0

### Added
- **The planner and analyst can run on a Claude Pro/Max subscription** by setting `DS_ROOT_LM` / `DS_SUB_LM` to `claude-agent-sdk/<model>`; this needs `uv sync --extra subscription`, a logged-in Claude Code CLI and no `ANTHROPIC_API_KEY`.
- **The studio has a page-height, three-column layout with a Verdict / Indicators / Change switch**, and the Change view reads the normalized content from the run's own trace.

### Changed
- **The classifier must stay on an OpenAI-compatible endpoint**: `config.from_env` rejects a `claude-agent-sdk/…` classifier, set directly or inherited from `DS_SUB_LM`, so a subscription-only run is not supported.

## 0.1.0

The initial release: classify a change into a judgement-only verdict, union the deterministic indicator evidence on read (MF3), build the response, emit the SIEM signal host-side, and export reward-free trajectories, all testable offline. Includes the metadata sandwich (MF1), the GitHub-allowlisted opt-in enrichment fetch (MF2), the pure-Python indicator suite, the `deep_classify` second-stage seam, progressive-disclosure attack skills, an offline hackerbot-claw reproduction, and the studio console.
