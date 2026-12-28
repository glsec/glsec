# glsec Rules

Rules are grouped by [OWASP Top 10 CI/CD Security Risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/). Each rule links to its full documentation with risk description, trigger examples, and safe alternatives.

[`advisories.yml`](advisories.yml) lists the known attacks behind these rules: which configuration shape glsec sees, at which severity, and which not.

---

## Credential Hygiene — [CICD-SEC-6](https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-06-Insufficient-Credential-Hygiene)

Secrets hardcoded, leaked through logs, or forwarded to unintended consumers.

| ID | Severity | Description |
|----|----------|-------------|
| [GL005](rules/GL005.md) | `error`/`warn` | Sensitive files, whole-directory uploads or `.git` in artifacts or a published Pages site |
| [GL027](rules/GL027.md) | `warn`  | Secret-like variable with a value committed in the pipeline file (long form, pre-fills the Run pipeline form) |
| [GL004](rules/GL004.md) | `warn`  | `CI_JOB_TOKEN` forwarded to a non-GitLab host |
| [GL006](rules/GL006.md) | `error` | Hardcoded secret in `variables:` block |
| [GL066](rules/GL066.md) | `error` | Inline registry credentials in `DOCKER_AUTH_CONFIG` instead of a masked CI/CD variable |
| [GL036](rules/GL036.md) | `error`/`warn` | Connection string with embedded credentials (`scheme://user:pass@host`) or a credential in a URL query parameter (`?token=…`) in `variables:` block |
| [GL010](rules/GL010.md) | `warn`  | `trigger: forward: pipeline_variables: true` leaks secrets to downstream pipeline (GitLab ≥ 14.9) |
| [GL037](rules/GL037.md) | `warn`  | `trigger:` job without `inherit: variables: false` — top-level secrets implicitly forwarded to downstream |
| [GL014](rules/GL014.md) | `error`/`warn`/`info` | Environment dumped into a `dotenv` report or an uploaded artifact — every variable, masked secrets and `CI_JOB_TOKEN` included; or a secret variable written into a file that artifacts, cache or a GitLab Pages site (`error`) upload; `info` when `artifacts:access` restricts the download |
| [GL018](rules/GL018.md) | `warn`/`info` | Secret variable re-exported at pipeline level — available to all jobs including untrusted ones; `info` for a job-level copy that a job's service image receives |
| [GL021](rules/GL021.md) | `warn`  | Secret variable value printed to job log via POSIX or PowerShell print commands |
| [GL032](rules/GL032.md) | `warn`  | SSH private key written to file via `echo` — key appears in job logs when debug tracing is active |
| [GL033](rules/GL033.md) | `error`/`warn` | `CI_DEBUG_TRACE`/`CI_DEBUG_SERVICES` committed — debug logging dumps variable values or service-container credentials to job logs |
| [GL029](rules/GL029.md) | `warn`  | `docker login -p` or `--password` exposes the password in the process table — use `--password-stdin` instead |
| [GL035](rules/GL035.md) | `warn`  | `git` command uses URL with embedded credentials (`user:token@host`) — token appears in job logs |
| [GL038](rules/GL038.md) | `error` | Hardcoded credential literal passed to CLI tool in script (`sqlcmd -P`, `mysql -p`, `PGPASSWORD=`, etc.), or in a URL query parameter (`?token=…`) |
| [GL088](rules/GL088.md) | `error` | Hardcoded token (GitLab, GitHub, AWS, SonarQube, …) in a script line instead of a masked CI/CD variable |
| [GL040](rules/GL040.md) | `warn`  | Script uses plain `ftp://` — credentials and content transmitted unencrypted |
| [GL052](rules/GL052.md) | `warn`  | User-controlled variable in `environment:name:` — attacker can craft a branch name that resolves to a protected environment and access its secrets |
| [GL059](rules/GL059.md) | `warn`  | `docker build --build-arg` with a secret-keyword name bakes the value into image layer metadata (visible via `docker history`) |
| [GL062](rules/GL062.md) | `warn`  | `printenv`, bare `env`, `set`, `export -p`, `declare -p`, `env -0` or a PowerShell `env:` listing dumps every variable (including secrets) to the job log |
| [GL068](rules/GL068.md) | `warn`  | `set -x` / xtrace in a script traces expanded commands — including secrets — to the job log |
| [GL070](rules/GL070.md) | `warn`  | Static cloud service-account credential in script (`gcloud --key-file`, `aws_secret_access_key`, `az --password`) — prefer keyless OIDC |
| [GL073](rules/GL073.md) | `warn`/`error` | Artifacts readable by everyone who can see the pipeline (`artifacts:public: true` / `artifacts:access: all`) — `error` when an exposed path looks sensitive |

---

## Dependency & Image Pinning — [CICD-SEC-3](https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-03-Dependency-Chain-Abuse)

Mutable references that allow silent substitution of images, templates, or packages.

| ID | Severity | Description |
|----|----------|-------------|
| [GL001](rules/GL001.md) | `error`/`warn` | Mutable image tag (`latest`, no tag); version-less variants as `warn`; optionally require image digests with `require_image_digest` |
| [GL003](rules/GL003.md) | `error`/`warn` | Remote `include:` with mutable or missing `ref`, or with a credential in its URL (`&private_token=…`); optionally require a full commit SHA on project includes with `require_include_sha` |
| [GL011](rules/GL011.md) | `error`/`warn` | Download-and-execute pattern in script (`curl \| bash`, `wget \| sh`); `warn` for an embedded payload decoded into a file |
| [GL016](rules/GL016.md) | varies  | Insecure transport — HTTP or `git://` (`include:remote`, scripts, variables) |
| [GL022](rules/GL022.md) | `warn`  | Package manager install or fetch-and-run launcher (`npx -y`, `dlx`, `uvx`) without version pin, or explicit update-to-latest in CI |
| [GL023](rules/GL023.md) | `warn`  | Lockfile not enforced (`npm install` instead of `npm ci`, `yarn install` without `--frozen-lockfile`, `uv sync` without `--locked`, `bun install` instead of `bun ci`, etc.) |
| [GL046](rules/GL046.md) | `error`/`warn` | Cache poisoning across the protected-branch boundary — `cache: key:` from a user-controlled variable, `cache: unprotect: true` on a job that writes the cache, or a registry build cache (Kaniko `--cache`, buildx `--cache-to type=registry`) with a fixed reference |
| [GL026](rules/GL026.md) | `warn`  | `git clone`/`checkout` uses a mutable ref (branch or tag) instead of a pinned commit SHA |
| [GL064](rules/GL064.md) | `warn`  | `include: component:` path is one edit from a popular component under a different namespace (typosquat) |
| [GL069](rules/GL069.md) | `warn`  | Package/image signature/auth verification bypassed (`apt --allow-unauthenticated`, `[trusted=yes]`, `apk --allow-untrusted`, `dnf --nogpgcheck`, `gpgcheck=0`, `zypper --no-gpg-checks`, pacman `SigLevel = Never`, `GOSUMDB=off`, `DOCKER_CONTENT_TRUST=0`) |
| [GL072](rules/GL072.md) | `warn`/`info` | Cross-project artifact download (`needs:project` or the job artifacts API) from a branch or variable `ref` — the consumed artifacts can be poisoned |
| [GL075](rules/GL075.md) | `warn`  | `include:` source (project / component / remote) not on the opt-in `allowed_include_sources` allowlist — provenance check complementing GL003's pinning |
| [GL079](rules/GL079.md) | `warn`  | `pip install --extra-index-url` adds a public index alongside the default — highest version wins across indexes, enabling dependency confusion |
| [GL090](rules/GL090.md) | `warn`  | Package publish job also runs dependency install code (`npm ci` + `npm publish`, `pip install -r` + `twine upload`, `bundle install` + `gem push`) — a dependency's install script or source build runs with the publish token |

---

## Poisoned Pipeline Execution — [CICD-SEC-4](https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-04-Poisoned-Pipeline-Execution) / [CICD-SEC-8](https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-08-Ungoverned-Usage-of-3rd-Party-Services)

User-controlled inputs and unversioned component references that allow malicious code to run inside the pipeline.

| ID | Severity | Description |
|----|----------|-------------|
| [GL002](rules/GL002.md) | `warn`  | User-controlled CI variable used unquoted in script, or spliced into code that `eval`, `sh -c` or an interpreter parses; unquoted ref names are `info` |
| [GL007](rules/GL007.md) | `error`/`warn` | CI variable interpolation in `image:` reference; `warn` when the variable resolves to a literal in the file |
| [GL015](rules/GL015.md) | `warn`  | Docker image tag built from user-controlled variable (`$CI_COMMIT_REF_SLUG` etc.) |
| [GL025](rules/GL025.md) | `warn`  | `curl`/`wget` uses a user-controlled CI variable — attacker can redirect the request to an arbitrary host |
| [GL041](rules/GL041.md) | `warn`  | `include: component:` without a pinned semver tag or commit SHA; optionally require a full commit SHA with `require_include_sha` |
| [GL044](rules/GL044.md) | `warn`  | MR-triggered job checks out `$CI_MERGE_REQUEST_SOURCE_BRANCH_SHA` — executes attacker-controlled code with `$CI_JOB_TOKEN` access |
| [GL051](rules/GL051.md) | `error`/`warn` | Unconstrained `spec:inputs` or job `inputs:` entry interpolated into `image:`, `script:` and similar keywords — caller can supply arbitrary values |
| [GL053](rules/GL053.md) | `info`  | Missing or unrestricted `workflow:rules` — pipelines run for every event, including untrusted fork merge requests |
| [GL065](rules/GL065.md) | `warn`  | `image:`/`services:` from a registry not in the opt-in `allowed_registries` allowlist |
| [GL067](rules/GL067.md) | `warn`  | `SECURE_ANALYZERS_PREFIX` (or `*_ANALYZER_IMAGE`) repoints managed security scanners off `registry.gitlab.com`, also through an analyzer image input of a GitLab security template or component |
| [GL078](rules/GL078.md) | `warn`  | Invisible / bidirectional Unicode control characters (Trojan Source) and line breaks only YAML sees — rendered file can differ from what runs |
| [GL083](rules/GL083.md) | `error`/`warn` | Reverse shell, backdoor or credential exfiltration in `script:` — connects the runner back to an attacker-controlled host, or sends a credential file, minted token, or the job environment to one |
| [GL093](rules/GL093.md) | `error` | Interpreter runs a file with a non-script extension (`node fonts/x.ttf`) — an executable payload disguised behind a data/asset/document extension (the PolinRider technique) |
| [GL094](rules/GL094.md) | `error` | SSH private key read and staged for exfiltration — piped into an encoder, archived, or copied off (`cat ~/.ssh/id_rsa \| base64`); a bare read is not flagged |
| [GL095](rules/GL095.md) | `error`/`warn` | Script reads the runner's own cloud or cluster identity — the instance metadata credential path (IMDS) or the Kubernetes service-account token; prefer a scoped OIDC token (`id_tokens:`) |
| [GL096](rules/GL096.md) | `error` | Script connects to a cryptocurrency mining pool — a `stratum+tcp://`/`ssl`/`tls` URL or a known pool host; building, cloning or imaging a miner is not reported |
| [GL097](rules/GL097.md) | `error` | Secret-like variable sent to an untrusted destination — a `curl`/`wget`/`nc` to a public bare IP or a webhook catcher/tunnel host (`webhook.site`, `*.ngrok.io`, …) with a `$*_TOKEN`/`$*_SECRET`/… in the same pipeline; publishing to a named service or a private IP is not flagged |
| [GL084](rules/GL084.md) | `error`/`warn` | CI variable interpolation in an `include:` target — the included configuration is picked at pipeline start |
| [GL085](rules/GL085.md) | `error`/`warn` | AI coding agent (Claude Code, Codex, Gemini CLI, Copilot CLI) run with approvals disabled, or with user-controlled text in its prompt |

---

## Supply Chain Integrity — [CICD-SEC-9](https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-09-Improper-Artifact-Integrity-Validation)

Downloads and executions that bypass integrity checks, enabling tampering mid-pipeline.

| ID | Severity | Description |
|----|----------|-------------|
| [GL020](rules/GL020.md) | `warn`  | File downloaded with `curl`/`wget` without checksum verification before execution |
| [GL045](rules/GL045.md) | `warn`  | Release job pushes artifacts without a signing step (`cosign sign`, `gpg --detach-sign`, `notation sign`) |

---

## Pipeline Flow & Access Control — [CICD-SEC-1](https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-01-Insufficient-Flow-Control-Mechanisms) / [CICD-SEC-5](https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-05-Insufficient-PBAC)

Gates bypassed, runners untrusted, or downstream pipelines outside access control.

| ID | Severity | Description |
|----|----------|-------------|
| [GL008](rules/GL008.md) | `warn`  | GitLab security scan job silenced — `allow_failure: true`, `when: manual`, or a lone `rules: [when: never]` |
| [GL012](rules/GL012.md) | `warn`  | `when: always` on a deploy/release job bypasses upstream quality gates |
| [GL013](rules/GL013.md) | `warn`/`info` | Production deploy or GitLab Pages job has no `rules:` or `only:` branch restriction, or a production deploy runs only in merge request pipelines or has a `rules:` entry that matches on any branch; `info` when the only restriction compares the ref name (`$CI_COMMIT_REF_NAME == "main"`) |
| [GL019](rules/GL019.md) | `warn`  | Deploy/publish job has no `resource_group:` — concurrent runs risk race conditions or partial deploys |
| [GL034](rules/GL034.md) | `warn`  | `trigger:` job without `strategy: mirror` / `depend` — child pipeline failures are silently ignored |
| [GL039](rules/GL039.md) | `warn`  | Security audit tool silenced with `\|\| true` — failures discarded, pipeline always green |
| [GL009](rules/GL009.md) | `warn`  | Overly broad OIDC `id_tokens` audience (GitLab ≥ 15.7) |
| [GL017](rules/GL017.md) | `warn`  | Deploy/publish job has no `tags:` — can run on any runner including untrusted self-hosted |
| [GL043](rules/GL043.md) | `warn`  | Unanchored regex on user-controlled variable in `rules:if` — prefix match can be bypassed by crafting a matching value |
| [GL071](rules/GL071.md) | `warn`  | Manual approval gate before a production deploy without `allow_failure: false` — optional by default, so the pipeline can deploy without it being triggered |
| [GL074](rules/GL074.md) | `warn`  | Tautological (always-true) `rules:if` condition — the gate is a no-op and the job runs in every context it was meant to restrict |
| [GL055](rules/GL055.md) | `warn`  | `DOCKER_HOST` points at the host Docker socket (`/var/run/docker.sock`) — full control of the runner's Docker daemon |
| [GL080](rules/GL080.md) | `warn`/`info` | Sensitive/deploy job with no pipeline-source guard (no `rules:`/`only:` or a `rules:` with no `if:`) — runs on every source including fork MRs; or a production deploy/package publish without `environment:` that runs only in MR pipelines; `info` when only weak deploy signals make the job sensitive, or when its guard only compares the ref name while merge request pipelines run |
| [GL081](rules/GL081.md) | `warn`/`info` | Job issues an OIDC `id_tokens:` credential or uses `identity: google_cloud` on an unrestricted pipeline source, or a `rules:` entry that matches on any branch — any branch or merge request can get cloud credentials (GitLab ≥ 15.7); `info` when every audience is listed in `restricted_oidc_audiences`, or when the only branch restriction compares `$CI_COMMIT_REF_NAME`/`$CI_COMMIT_REF_SLUG` |
| [GL082](rules/GL082.md) | `warn`  | Managed security scan switched off by CI/CD variable (`SAST_DISABLED`, `SECRET_DETECTION_DISABLED`, …) — the template's jobs never run |
| [GL089](rules/GL089.md) | `warn`  | Renovate runs with autodiscovery and no filter — the bot works on every project its token can reach |
| [GL091](rules/GL091.md) | `warn`  | `rules:if` grants on a spoofable identity — `$CI_COMMIT_AUTHOR`, `$GITLAB_USER_NAME` or `$CI_COMMIT_USER_LOGIN` matched with `==`/`=~` |
| [GL092](rules/GL092.md) | `info`  | Publish job with a PyPI or npm trusted-publishing OIDC token (`id_tokens:` audience `pypi` or `npm:registry.npmjs.org`) and no `environment:` |
| [GL098](rules/GL098.md) | `warn`/`info` | `$CI_PIPELINE_SOURCE == "merge_request_event"` in a child pipeline a merge request pipeline starts — never true there (the source is `parent_pipeline`); `warn` when a `when: never` exclusion therefore excludes nothing |

---

## Insecure Configuration — [CICD-SEC-7](https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-07-Insecure-System-Configuration)

Misconfigured CI settings that expand the attack surface or leak build context.

| ID | Severity | Description |
|----|----------|-------------|
| [GL024](rules/GL024.md) | `info`  | Pipe in a script a new shell runs (`sh -c`, `ssh`) without `pipefail` — the runner sets it only for the job's own shell |
| [GL028](rules/GL028.md) | `warn`  | `artifacts: untracked: true` without sensitive-file exclusions may archive `.env`, keys, and other secrets |
| [GL030](rules/GL030.md) | `warn`  | `ssh-keyscan` at runtime blindly trusts the remote host key — MITM risk on shared runner networks |
| [GL031](rules/GL031.md) | `error` | `DOCKER_TLS_CERTDIR: ""` disables Docker daemon TLS — exposes port 2375 unauthenticated on the runner network |
| [GL042](rules/GL042.md) | `warn`  | TLS certificate verification disabled (`curl -k`, `wget --no-check-certificate`, `GIT_SSL_NO_VERIFY`, etc.) |
| [GL047](rules/GL047.md) | `warn`  | SSH connection to remote host as `root` — use a least-privilege service account instead |
| [GL048](rules/GL048.md) | `error` | `StrictHostKeyChecking` disabled in SSH command or config — host identity not verified, enabling MITM attacks |
| [GL049](rules/GL049.md) | `warn`  | Deploy job with `interruptible: true` — mid-run cancellation leaves the target environment in an undefined state |
| [GL050](rules/GL050.md) | `warn`  | `sudo` in CI script — escalates to root, amplifying blast radius if the pipeline is compromised |
| [GL054](rules/GL054.md) | `warn`  | `docker:dind` service (or `DOCKER_HOST` pointing at it) implies a privileged runner with full host root access |
| [GL056](rules/GL056.md) | `warn`  | `docker run --privileged` in a script grants the container full host kernel access |
| [GL057](rules/GL057.md) | `error`/`warn` | `docker run --cap-add` with dangerous Linux capabilities (`ALL`, `SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `NET_ADMIN`) |
| [GL058](rules/GL058.md) | `warn`  | `docker run --network host` removes network isolation from the runner host |
| [GL060](rules/GL060.md) | `error`/`warn` | `docker run -v` mounts a sensitive host path (`/`, `/etc`, `/root`, `/proc`, `/sys`, …) breaking isolation |
| [GL061](rules/GL061.md) | `warn`  | `docker run --pid host` shares the host PID namespace — container can see/signal all host processes |
| [GL076](rules/GL076.md) | `warn`  | `docker run --security-opt seccomp=unconfined` / `apparmor=unconfined` disables kernel-level confinement — widens the escape surface without `--privileged` |
| [GL077](rules/GL077.md) | `warn`  | `docker run --ipc host` shares the host IPC namespace — container can read host shared memory and signal host processes |
| [GL063](rules/GL063.md) | `warn`  | `chmod` grants world-writable permissions (`777`, `a+w`, `o+w`) — TOCTOU risk on shared runners |
| [GL086](rules/GL086.md) | `error` | Script line that YAML parses as a mapping (unquoted `: `) — GitLab rejects the pipeline and the command is never checked |
| [GL087](rules/GL087.md) | `warn`  | Duplicate key in a mapping — GitLab uses the last value, the earlier one is dead configuration |
| [GL099](rules/GL099.md) | `error` | `rules:` entry that is not a mapping, such as a quoted `'if: …'` — GitLab rejects the pipeline, and the guard it meant is missing |

---

## OWASP ASVS v4.0.3 — V14 (Build and Deploy) mapping

A subset of rules is mapped to [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/) v4.0.3 Chapter V14 requirements, surfaced in JSON output (`asvs` field) and SARIF (an `OWASP ASVS` taxonomy) for compliance evidence.

> **Why v4.0.3 and not 5.0.0?** ASVS 5.0.0 restructured the standard and removed the V14 "Configuration" CI/CD and build-pipeline requirements — build environment isolation, pipeline integrity, security-tooling gates and the like have no equivalent in 5.0.0, which narrowed its scope to the application itself. Since those controls are exactly what glsec lints, v4.0.3 V14 remains the most accurate mapping for a CI/CD security linter. The pin is reviewed against each new ASVS release (see [#290](https://github.com/glsec/glsec/issues/290)).

| ASVS requirement | Rules |
|---|---|
| V14.2.1 — Components from trusted, maintained sources | GL003, GL011, GL016, GL065, GL067, GL075 |
| V14.2.2 — Components up to date and pinned | GL001, GL022, GL023, GL026, GL041 |
| V14.2.3 — Dependencies verified for integrity | GL020 |
| V14.3.1 — Pipeline config protected from modification | GL003, GL019, GL084 |
| V14.3.2 — Security tools run and failures block the build | GL008, GL039, GL082 |
| V14.3.3 — Secrets absent from source and logs | GL006, GL014, GL018, GL021, GL027, GL032, GL033, GL035, GL036, GL038, GL066, GL068 |
| V14.3.4 — Build environment isolated | GL007, GL015, GL025, GL083, GL090 |
| V14.4.1 — Third-party CI/CD service dependence minimised | GL041 |
