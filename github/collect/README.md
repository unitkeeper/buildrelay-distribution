# BuildRelay collect action

Run this composite action after an existing iOS build on Apple silicon macOS. It downloads a pinned collector, verifies its SHA-256, and calls `buildrelay collect` once. The collector reads an existing run JSON file and leaves `manifest.json` and `events.jsonl` in the current job’s temporary directory. Pass the output paths to another step in that job.

For an enrolled staging job, use the workflow template from the same verified distribution release as the pinned collector. The template installs that collector once, runs `buildrelay handoff runner` before and after collection, and passes the same binary to this action through `collector-path`.

## Configure the workflow

1. Have the existing build step or hook write the collector run file even when the native command fails. Capture the native exit code immediately. When piping `xcodebuild` through `tee` in Bash, capture `PIPESTATUS[0]` before running another command. Leave the build step’s original exit status intact.
2. Set `collector-version` to a published `v`-prefixed SemVer tag. Set `collector-sha256` to its reviewed 64-character lowercase SHA-256 digest. Keep the version and digest in your workflow or reviewed configuration.
3. Pin the action to the full supported distribution commit SHA. Add this step after the completed native build step, which has the step ID `native` in the example.

```yaml
- name: Collect BuildRelay evidence
  id: buildrelay
  if: ${{ !cancelled() && (steps.native.outcome == 'success' || steps.native.outcome == 'failure') }}
  continue-on-error: true
  uses: unitkeeper/buildrelay-distribution/github/collect@<FULL_DISTRIBUTION_COMMIT_SHA>
  with:
    run-file: ${{ runner.temp }}/buildrelay-run.json
    collector-version: <PUBLISHED_TAG>
    collector-sha256: <REVIEWED_SHA256>
```

`continue-on-error` keeps collection advisory for the ordinary build. The wrapper’s exit status describes collection. The saved run file carries the native outcome. The `manifest-path` and `events-path` outputs are available once both files exist. An empty events file is valid if there were no measurements.

The run file is a JSON object with `schemaVersion: 1` and a `manifest` containing the version 1 run manifest. It can include a `workspace` directory and an `xcode` object with `timingOutput` or `resultBundle`. Relative paths inside the run file resolve beside it. Preserve the checkout and provider identifiers supplied by the enrolled build hook. GitHub's `GITHUB_JOB` value is a workflow job key. The run manifest requires a provider job ID. Store the run file, timing output, and result bundle outside the application checkout so collection does not make that checkout dirty.

## Prepare a report for staging

Pass the optional `runner-report-config` input with a local JSON file containing `organizationId` and the `dataPolicy` returned by the enrolled runner session. The `runner-report-path` output contains the policy-filtered upload body. Use only that output for `POST /v1/runner/run-reports`. Keep the session bearer out of the config and local evidence files.

## Mirror and trust

The default download path is `https://github.com/unitkeeper/buildrelay-distribution/releases/download/<TAG>/buildrelay-darwin-arm64`. Optionally set `mirror-base-url` to an HTTPS base URL that serves `<TAG>/buildrelay-darwin-arm64` relative to that base. A mirror uses the same reviewed digest. Mirror URLs can include a host, port, and simple path. Use a base URL without credentials, query parameters, or fragments.

To download alongside a long native build, prepare the pinned raw binary under `RUNNER_TEMP` and pass its absolute path as `collector-path`. The action copies the file into its private directory and checks the byte limit and the same required SHA-256 before running the copy. Leave the input empty to use the default verified HTTPS download.

Set `advisory-build-log-timeout` to a duration from `250ms` to `8s` to bound export of the best-effort Xcode build log in overhead-sensitive jobs. Export that exceeds this deadline leaves advisory build tasks unavailable. The independent timing-summary and test-inventory reads keep their normal budgets.

Set `diagnostics: 'true'` with a collector version that supports `--timings-json` to print download or copy, digest, and collection durations. Collector diagnostics contain fixed stage names, integer millisecond durations, and outcomes.

The action uses the job’s existing GitHub permissions and needs no credentials of its own. Evidence stays local to the customer’s runner. Fork and Dependabot data can support advisory observations from an isolated `pull_request` workflow. Keep these observations out of trusted finalization. Run the action from the official distribution repository and use a trusted workflow configuration to select the pins. Raw timing output and `.xcresult` remain at their original locations.

GitHub references for [composite actions](https://docs.github.com/en/actions/reference/workflows-and-actions/metadata-syntax#runs-for-composite-actions), [action pinning](https://docs.github.com/en/actions/reference/security/secure-use#using-third-party-actions), and [step outcomes](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#steps-context).
