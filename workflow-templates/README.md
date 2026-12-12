# BuildRelay GitHub Actions workflows

Use [collect-ios.yml](collect-ios.yml) for observation and [benchmark-ios.yml](benchmark-ios.yml) for authorized benchmark pairs. [propose-ios.yml](propose-ios.yml) makes a maintainer-staged patch available for human review. These workflows implement Technical Specification §§13, 14 and 15.

## Record the build type

`collect-ios.yml` installs the pinned collector first and runs `buildrelay handoff runner observe-build` before the native build. The step checks the directory in `BUILDRELAY_DERIVED_DATA`. It records `clean` when the directory is missing or empty and `incremental` when it holds anything else. Build with `xcodebuild -derivedDataPath "$BUILDRELAY_DERIVED_DATA"` so the observation describes the build that runs. `handoff runner prepare` copies the observation into the run's `native.cacheMode` only when it matches the same run, attempt and job and is less than 24 hours old. A build type the native hook writes itself is discarded. Comparable runs (spec v0.2.6 §10.1) need this value and the collector's observed Xcode version.

## Install the benchmark

Activate benchmark dispatch after BuildRelay has registered the protected workflow and the runner endpoints are available for the enrollment. Use a collector release that supports the ordered arm jobs, signed scenario, prepared snapshot format, and `inspect-tests` decoder.

1. Copy `benchmark-ios.yml` to `.github/workflows/buildrelay-benchmark.yml` on the protected default branch. Register that exact workflow and ref with BuildRelay. Use `BUILDRELAY_BENCHMARK_WORKFLOW_REF` for the full GitHub workflow ref, for example `example/mobile/.github/workflows/buildrelay-benchmark.yml@refs/heads/main`.
2. Provision two isolated runner groups for this repository. Set `BUILDRELAY_CONTROL_RUNNER_GROUP` and `BUILDRELAY_CONTROL_RUNNER_LABEL` for the trusted prepare and finalize jobs. Set `BUILDRELAY_EPHEMERAL_RUNNER_GROUP` and `BUILDRELAY_EPHEMERAL_RUNNER_LABEL` for disposable Apple silicon macOS machines. Register each machine with `--ephemeral`, provision a clean machine per job, and destroy it after the job. Keep customer credentials and any shared build caches off the disposable machines.
3. Install Xcode 27.2 (27B52), an eligible iOS Simulator, Apple Git, and Python 3.9 or later for the collector install step on the approved runner image. Select that Xcode installation with `xcode-select` when preparing the image. The collector checks its version and build against the signed plan. Set `BUILDRELAY_BENCHMARK_RUNNER_CLASS` and `BUILDRELAY_BENCHMARK_RUNNER_IMAGE` to the registered tuple.
4. Set `BUILDRELAY_PUBLIC_ORIGIN` to `https://staging.buildrelay.sh` or `https://api.buildrelay.sh`. Set `BUILDRELAY_PLAN_TRUST_BASE64` to the standard Base64 encoding of the BuildRelay-provided public trust JSON. Verify the signing key fingerprint through your onboarding channel before setting it. Rotation uses an overlapping public key set supplied through the same channel.
5. Set `BUILDRELAY_BENCHMARK_COLLECTOR_VERSION` and `BUILDRELAY_BENCHMARK_COLLECTOR_SHA256` to the exact audited collector release and its binary checksum. Each job downloads that release binary, verifies its checksum, and runs `buildrelay handoff benchmark claim|prepare|run|finalize`. The collector refuses to run a handoff from a binary whose checksum differs from the pin.

The template starts a registered pair from its pinned base checkout. BuildRelay dispatches each pair after approval with both plan and dispatch IDs and the persisted launch order. The two arm jobs receive bounded prepared snapshots and signed plans from GitHub artifacts. They run in order on separate disposable machines. If a benchmark run needs another attempt, request a new registered dispatch from BuildRelay.

When the signed plans offer renewal, the protected prepare job confirms both plans bind the same checkout and provider job, then requests their renewals before checkout. It retains the exact detached proof with each original plan. The collector verifies the proof during packaging and arm execution. A refused renewal stops preparation before checkout.

The initial template supports the signed `cold` scenario. An `output_cold` scenario also requires a separately provisioned and approved dependency seed that matches its signed digest.

The prepare job can read repository contents and mint a GitHub OIDC assertion. The finalize job can mint a separate assertion to request reconciliation. Each assertion is minted for the exact HTTPS endpoint it calls. Arm jobs have empty GitHub workflow permissions. Native commands receive only the approved execution environment. The prepare job retains a separate manifest-only attestation for each arm as `buildrelay-prepare-<arm>-<run>-<attempt>`. BuildRelay can reconcile the attested trees without fetching the repository snapshot.

Each arm keeps its bounded result metadata and optional XCResult as GitHub artifacts with one-day retention. The finalize job downloads the exact prepared manifest, result metadata, and XCResult IDs using the current run's provider artifact transport. The download action verifies the provider hash and keeps the original ZIP. The handoff checks each ZIP digest again. The two metadata archives carry one JSON file of at most 16 KiB each and are limited to 64 KiB each before Base64 encoding. The handoff validates their contents against the signed arm plan before forwarding the exact ZIP bytes.

The pinned decoder reads at most 64 MiB of native data across 4,096 entries and checks the producing and local Xcode version before returning hashed test identifiers. Finalization sends the verified metadata ZIPs, provider IDs and digests, and a scrubbed inventory of at most 1,024 tests in a report of at most 600 KiB. The raw XCResult remains in the customer's GitHub Actions environment. BuildRelay independently reconciles the run, attempt, producer jobs and artifact metadata. Missing producer bindings or unusable evidence leave the benchmark incomplete.

### Independent runner state

Enroll a host supervisor that keeps the proof-signing key outside the build guest and independently verifies the provider's job assignment and the signed plan. Measurements normally originate outside the guest. For the exact enrolled Release 1 self-hosted Apple silicon iOS Simulator profile, the supervisor may accept measurements from a pinned, signed, Apple-entitled observer inside a sealed, single-job macOS guest (spec §15.3). Keep that observer and its authenticated host channel outside the unprivileged arm's trust domain. [Apple Endpoint Security](https://developer.apple.com/documentation/endpointsecurity)

Verify the cache, toolchain, SwiftBuild service, and simulator state at the gated launch of the exact Xcode executable and argument vector. Confirm the actual exec under the same one-use job binding and effective signed lease. Treat boot and image checks as provisioning evidence. Reject a missing observer, stale state, event gaps, or a state change before native launch.

Set `BUILDRELAY_RUNNER_INITIAL_STATE_TRUST_BASE64` to standard Base64 for the agreed public trust JSON `{"keys":[{"keyid":"…","publicKeyPem":"…"}]}`. The trusted finalize job uses this bundle to authenticate proof and check its allowed fields before forwarding the result archive. The arm only transports the proof.

For each arm, deliver one signed statement to `$RUNNER_TEMP/buildrelay-bootstrap/runner-initial-state.dsse.json` before the native command returns. Publish the regular file atomically after bootstrap. The handoff carries its exact bytes as Base64 in the existing result artifact, with a 6 KiB envelope limit. BuildRelay independently verifies the proof against the approved workload and GitHub job. A completed native run with missing proof remains incomplete.

Use a P-256 SHA-256 signature in ASN.1 DER form over DSSE's pre-authentication encoding for the media type `application/vnd.buildrelay.runner-initial-state.v1+json`. The UTF-8 JSON payload is limited to 4 KiB. Use one signature with the enrolled `keyid`. [DSSE protocol](https://github.com/dsse-lf/dsse/blob/master/protocol.md)

| Field | Signed value |
| --- | --- |
| `schemaVersion` | `1` |
| `audience` | The enrolled BuildRelay HTTPS origin followed by `/v1/runner/run-reports` |
| `subject` | `organizationId`, `projectId`, `planId`, `dispatchId`, `arm`, `providerRun`, and `workflowRef` from the plan. Include `planDigest` for the exact plan envelope bytes, `workflowRevision` from the pinned plan revision, the reconciled decimal `providerJobId`, `providerRunnerId`, `providerRunnerGroupId`, and `leaseRenewalDigest` for the adopted signed renewal or `null`. Digests are lowercase SHA-256 with the `sha256:` prefix. |
| `runner` | `runnerClass` and the independently established `executionTuple`, matching the plan's `runnerConstraints` |
| `observedAtMs`, `nativeStartedAtMs` | Integer UTC milliseconds for the pre-launch state check and the pinned native launch, within the GitHub validation step and effective signed lease |
| `scenario` | The plan's `scenarioId` and `initialState`, the arm's `cacheScope`, and the approved `dependencySeedDigest` or `null`. Record `derivedDataState` and `moduleCacheState` as `empty`, `swiftPackageState` as `empty` for cold or `seeded` for output-cold, `remoteBuildCachePolicy` as `disabled`, `daemonState` as `fresh` for cold or `fresh` or `warm` for output-cold, and `simulatorState` as `booted` or `shutdown`. |

For `cacheScope`, hash the same compact UTF-8 JSON array the collector uses. Its entries are `"buildrelay_cache_scope_v1"`, organization ID, project ID, experiment ID, trial ID, dispatch ID, plan ID, arm, provider run ID, and provider attempt ID, in that order. Use Go JSON string escaping, including for `<`, `>`, `&`, U+2028, and U+2029. The hash identifies the scope. The supervisor separately verifies its actual isolation and cache state.

The proof is part of the immutable result artifact and must be available for the first finalizer report. Before enrolling a supervisor key or enabling live dispatch, verify successful delivery from a fresh guest. Verify that a restored guest, an interrupted event stream, a changed prelaunch state, an inaccessible observer, and proof replay across jobs all leave the receipt without qualified proof.

## Export a maintainer-staged proposal

Copy `propose-ios.yml` to `.github/workflows/buildrelay-propose.yml` and set `BUILDRELAY_PROPOSE_WORKFLOW_REF` to its full protected ref. Pin the collector with `BUILDRELAY_PROPOSE_COLLECTOR_VERSION` and `BUILDRELAY_PROPOSE_COLLECTOR_SHA256` and use the disposable runner group. The workflow verifies that release binary and runs `buildrelay handoff propose`. A maintainer stages a reviewed Git diff as `.buildrelay/proposals/<id>.diff` on the protected default branch. Dispatch with its lowercase ID, up to 64 characters using letters, digits, underscores or hyphens and starting with a letter or digit. The workflow exports one Git diff of at most 1 MiB. Send the approved proposal through BuildRelay’s experiment submission flow so it can validate patch scope and obtain human approval before dispatch.

## Run local handoff checks

```sh
(cd collector && go test ./internal/handoff/ ./cmd/buildrelay/)
python3 -B -m unittest discover -s infra/distribution -p 'test_workflow_templates.py'
```

The Go tests require Git for snapshot reconstruction, and the workflow tests require Ruby for YAML parsing. They use synthetic inputs and make no GitHub or BuildRelay requests.
