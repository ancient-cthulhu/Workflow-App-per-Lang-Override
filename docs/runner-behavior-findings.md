# Runner behavior findings

Tested on 2026-12-10 in the `test-bulk-org-1` org against its central `veracode` repo and the `verademo` developer repo. Each round changed the central `veracode.yml` (and, where noted, added a repo-level `veracode.yml` to `verademo`), opened an issue with a Veracode scan command, read `GET /repos/test-bulk-org-1/veracode/actions/runs/{id}/jobs`, recorded each job's `labels`, then cancelled any queued run. Labels like `vc-test-*` match no runner, so jobs stay queued and show exactly what they asked for.

After the last round the central `veracode.yml` was restored to its original blob SHA `43bef2dea11b19e637e83179573d0d838b35b3a6` (verified by a fresh GET), the temporary `verademo/veracode.yml` was deleted, `verademo` Actions settings were restored to `{"enabled": true, "allowed_actions": "all"}`, and no queued runs were left.

## Environment (Phase A)

- Central `veracode.yml`: no `runs_on`, no `use_custom_workflow`. Scan sections `veracode_static_scan`, `veracode_sca_scan`, `veracode_iac_secrets_scan`; issue commands enabled.
- Central workflows: customized, but `veracode-sca-scan.yml` uses `build_runs_on` (v2.1.9 behavior) and `veracode-default-build.yml` has `build-prepare` / `build-linux` / `build-windows` jobs gated on `needs.build-prepare.outputs.runner_os` (v1.0.3+). `update-cli` and metadata jobs are hard-coded to `ubuntu-latest`.
- No self-hosted runners: `repos/test-bulk-org-1/veracode/actions/runners` returned `total_count: 0`; job history shows only GitHub-hosted runners.
- With a classic PAT (`repo, read:org, workflow, gist`), `orgs/{org}/actions/permissions`, `orgs/{org}/actions/runner-groups`, `orgs/{org}/actions/runners` and `orgs/{org}/actions/permissions/self-hosted-runners` return HTTP 403 ("needs the admin:org scope"). The tool treats these as optional.
- Workflow App installation: all repositories; permissions actions read, checks write, contents write, issues write, metadata read, pull_requests write, security_events write.

## Results

| Round | Central change | Repo change | Command | Runs | Labels requested |
|---|---|---|---|---|---|
| R1 plain string | `actions.veracode_static_scan.build.runs_on: vc-test-plain-static`, `actions.veracode_sca_scan.build.runs_on: vc-test-plain-sca` | none | Veracode All Scans (#6) | 3 | Static "Build preparation": `vc-test-plain-static`. SCA "Identify the runner OS": `vc-test-plain-sca`. Check run, Validations, cleanup and all IaC/Secrets jobs: `ubuntu-latest`. |
| R2 flow list | `...static...runs_on: [self-hosted, vc-test-flow]` | none | Veracode All Scans (#7) | 0 | No workflow run of any scan type started. |
| R3 block list | `runs_on:` + `- self-hosted` / `- vc-test-block` | none | Veracode All Scans (#8) | 0 | No workflow run started. |
| R4 comma string | `runs_on: 'self-hosted, vc-test-comma'` | none | Veracode All Scans (#9) | 3 | Static "Build preparation": `['self-hosted', 'vc-test-comma']`. Other jobs `ubuntu-latest`. |
| R5 group forms | `{group: vc-test-group}` (static) and block `group:` + `labels:` (SCA) | none | Veracode All Scans (#10) | 0 | No workflow run started. |
| R6 default only | `default.runs_on: ubuntu-22.04` | none | Veracode All Scans (#11) | 3 | Every job, including static build and SCA, asked for `ubuntu-22.04`. |
| R7 actions merge | `actions.veracode_static_scan.build.runs_on: ubuntu-22.04` | `actions.veracode_sca_scan.build.runs_on: vc-test-repo-sca` | Veracode All Scans (#12) | 3 | SCA "Identify the runner OS": `vc-test-repo-sca`. Static build jobs: `ubuntu-22.04`. Others `ubuntu-latest`. |
| R8 top-level merge | none | `veracode_static_scan:` with only `push.trigger: false`, `pull_request.trigger: false` | Veracode SAST Scan (#13) | 1 | Static Code Analysis ran; all jobs `ubuntu-latest`. The issue command defined only centrally still triggered. |
| B6 Actions off on developer repo | none | `verademo` Actions disabled | Veracode SAST Scan (#14) | 1 | Static Code Analysis ran in the central repo as normal. |

## Conclusions

1. **Value formats (B3).** The Workflow App passes a plain label and a comma-separated string through to `runs-on`. A YAML flow list, a block list and a `group:` mapping make it start no scan at all, with no visible error. The tool writes only a single label or a quoted comma string, converts list input, never writes `group:`, and flags repositories whose own `veracode.yml` uses a list or group form. The previous README advice (`--windows-runner '[self-hosted, windows]'`) produced the rejected form; managed files written that way are recognised and regenerated in the comma form.
2. **Merge depth (B1).** Repo-level `actions:` and top-level scan blocks merge key by key with the central config. Writing only `actions.<scan>.build.runs_on` changes only that build and keeps every other central setting.
3. **Fallback (B2).** When `actions.<scan>.build.runs_on` is unset, build and SCA follow `default.runs_on`. In an org whose central default is self-hosted, a Windows-bound repo needs an explicit Windows build label; the tool writes one only from `--runner-map` or a single discovered pool.
4. **SCA (B4).** On this central version the SCA job follows `actions.veracode_sca_scan.build.runs_on`. The tool checks `veracode-sca-scan.yml` for `build_runs_on` per org and writes no SCA runner when it is missing.
5. **Only build jobs move.** Check run, validations, policy/pipeline scan, IaC/secrets and cleanup jobs stay on `default.runs_on`, so `actions.<scan>.build.runs_on` is the minimal change.
6. **Developer repo Actions (B6).** Scans run in the central repo, so a developer repo with Actions disabled is still scanned (without `use_custom_workflow`). Only the central repo's Actions state matters for the default path.

## Not verified live

- **B5, runner-group access.** No self-hosted runners exist in the test org. Per GitHub's docs the job runs in the central repo, so the group must be granted to the central repo; discovery uses `runner-groups?visible_to_repository=<central repo>` and is covered by unit tests with fake API data (single pool, two pools, mixed OS group, empty group, workflow-restricted group, group not granted, public central repo).
- `use_custom_workflow` builds (no such repo in the test org). The tool writes no static build runner for them.
- Orgs that disable standard GitHub-hosted runners: no API exposes the setting; use `"standard_hosted_disabled": true` in `--runner-map`.

## Differences from the original research notes

- Lists and `group:` forms are not passed through; they stop the scan.
- Developer repos do not need Actions enabled for the default (central) build path.
- Repo-level blocks deep-merge, so the conservative "repo block replaces central" assumption is unnecessary; the tool still never rewrites a hand-written `actions:` block and reports those repos instead.
