# @erseni/scan

The [erseni scan](https://scan.erseni.com) API in two shapes: an MCP server that lets an AI assistant
scan a website, read every finding with its fix and compare with the last scan, and a CI check that
fails a pipeline on new findings or on a score below a minimum.

Both need an API token of an erseni scan account on the Pro, Agency or Business plan. Create it on the
[API tokens page](https://scan.erseni.com/api-tokens); the plans are on the
[pricing page](https://scan.erseni.com/pricing). A token of a Free account is refused with that link.

The scanner reaches only public addresses. A preview environment behind a login cannot be scanned yet.

## MCP server

```bash
claude mcp add erseni-scan --env ERSENI_SCAN_TOKEN=<token> -- npx -y @erseni/scan mcp
```

Called without any argument, `erseni-scan` starts the server too when stdin is not a terminal, which is
how an MCP client runs it; in a terminal it prints the help instead.

Other clients (Cursor, Windsurf, Claude Desktop) take the same command in their MCP configuration:

```json
{
    "mcpServers": {
        "erseni-scan": {
            "command": "npx",
            "args": ["-y", "@erseni/scan", "mcp"],
            "env": { "ERSENI_SCAN_TOKEN": "<token>" }
        }
    }
}
```

| Tool | What it does |
| --- | --- |
| `scan_website` | starts a scan of a URL and returns its token |
| `get_scan_result` | waits for the scan and returns the score, the category scores and every finding with severity, explanation and remediation |
| `get_security_result` | the security dimension only: score, checks and findings |
| `compare_scans` | new, resolved and unchanged findings against the scan of the same address before, or against a scan you name |

The usual loop: scan, fix the findings in the code, deploy, scan again, compare.

## CI check

```bash
ERSENI_SCAN_TOKEN=<token> npx -y @erseni/scan ci --url https://example.com/ --severity high
```

The check starts a scan of every URL, waits for the result, compares it with a baseline and decides.
Options come from `.erseni-scan.json` in the working directory and from flags; a flag wins over the file.

```json
{
    "urls": ["https://example.com/", "https://example.com/shop"],
    "baseline": "previous",
    "onMissingBaseline": "warn",
    "severity": "high",
    "minScore": 70,
    "minCategoryScores": { "security": 80 },
    "excludeCategories": ["accessibility"],
    "ignore": ["security.hsts-not-preloaded"],
    "mode": "fail",
    "timeoutSeconds": 2700,
    "locale": "en-gb",
    "format": "text"
}
```

| Key | Flag | Meaning |
| --- | --- | --- |
| `urls` | `--url` | addresses to scan, the flag is repeatable or comma separated |
| `baseline` | `--baseline` | `previous` counts findings new against the scan of the same address before this one, a scan token counts findings new against the state of the URL when that scan finished, `none` counts every finding |
| `onMissingBaseline` | `--on-missing-baseline` | what a URL without an earlier scan to compare with does to the check of new findings: `warn` (default) passes with a warning, `pass` passes with a note, `fail` fails. A freshly set up pipeline stays green on its first run; every other gate, such as `minScore`, still holds |
| `severity` | `--severity` | lowest severity that counts: `critical`, `high`, `medium` or `low`. A finding no rated finding names counts at every threshold |
| `minScore` | `--min-score` | minimum overall score from 0 to 100; a score that was not measured fails |
| `minCategoryScores` | `--min-category-score key=n` | minimum score of a group (`security`, `accessibility`, ...) or a category (`headers`, `transport`, ...) |
| `includeCategories` | `--include-category` | only findings of these groups or categories |
| `excludeCategories` | `--exclude-category` | leave out findings of these groups or categories |
| `ignore` | `--ignore` | leave out findings by code or by check key |
| `mode` | `--mode` | `fail` fails the job, `warn` reports and keeps it green |
| `timeoutSeconds` | `--timeout` | how long to wait for each scan |
| `locale` | `--locale` | `en-gb` or `de-de` |
| `format` | `--format` | `text`, `json`, `github` (annotations) or `gitlab` (Code Quality report) |
| `output` | `--output` | write the output to a file instead of stdout |

Exit codes: `0` passed, `1` the check failed, `2` a scan failed, timed out, opened no
page of the website or cannot be compared, `3` configuration or access error (missing token, plan
without API access, invalid option or baseline). A scan that failed stays
exit `2` in mode `warn` too: only findings and scores are softened.

## Pipelines

Every example is a complete configuration in `examples/`: the API token comes from a secret, and the job
fails when a finding from severity `high` is new against the scan of the same address before. The first
run of an address has no earlier scan: with `--on-missing-baseline warn` it passes with a warning, and
from the second run on it compares.

### GitHub Actions

Store the API token as the repository secret `ERSENI_SCAN_TOKEN`. Findings appear as annotations on the run.

`.github/workflows/erseni-scan.yml`:

```yaml
name: erseni scan

on:
  push:
    branches: [main]
  workflow_dispatch:

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: Erseni/scan-cli@main
        with:
          token: ${{ secrets.ERSENI_SCAN_TOKEN }}
          url: https://example.com/
          args: --baseline previous --on-missing-baseline warn --severity high
```

### GitLab CI

Set `ERSENI_SCAN_TOKEN` as a masked CI/CD variable. The included job writes a Code Quality report, so new findings show up in the merge request.

`.gitlab-ci.yml`:

```yaml
include:
  - remote: https://raw.githubusercontent.com/Erseni/scan-cli/main/gitlab/erseni-scan.gitlab-ci.yml

stages:
  - test

variables:
  ERSENI_SCAN_URL: https://example.com/
  ERSENI_SCAN_ARGS: --baseline previous --on-missing-baseline warn --severity high
```

### Jenkins (Declarative Pipeline)

A Secret text credential with the ID `erseni-scan-token`; the Docker Pipeline plugin runs the Node container.

`Jenkinsfile`:

```groovy
pipeline {
    agent {
        docker { image 'node:24-alpine' }
    }
    environment {
        ERSENI_SCAN_TOKEN = credentials('erseni-scan-token')
        npm_config_cache = "${env.WORKSPACE}/.npm"
    }
    stages {
        stage('erseni scan') {
            steps {
                sh 'npx --yes @erseni/scan@0.1.3 ci --url https://example.com/ --baseline previous --on-missing-baseline warn --severity high'
            }
        }
    }
}
```

### TeamCity (Kotlin DSL)

Store the token as a secure value in the project settings and put the generated token in place of `<token-id>`.

`.teamcity/settings.kts`:

```kotlin
import jetbrains.buildServer.configs.kotlin.*
import jetbrains.buildServer.configs.kotlin.buildSteps.script
import jetbrains.buildServer.configs.kotlin.triggers.vcs

version = "2026.03"

project {
    buildType(ErseniScan)
}

object ErseniScan : BuildType({
    name = "erseni scan"

    vcs {
        root(DslContext.settingsRoot)
    }

    params {
        password("env.ERSENI_SCAN_TOKEN", "credentialsJSON:<token-id>")
    }

    steps {
        script {
            name = "erseni scan"
            scriptContent = "npx --yes @erseni/scan@0.1.3 ci --url https://example.com/ --baseline previous --on-missing-baseline warn --severity high"
            dockerImage = "node:24-alpine"
        }
    }

    triggers {
        vcs {}
    }
})
```

### Bitbucket Pipelines

A secured repository variable `ERSENI_SCAN_TOKEN`.

`bitbucket-pipelines.yml`:

```yaml
image: node:24

pipelines:
  branches:
    main:
      - step:
          name: erseni scan
          script:
            - npx --yes @erseni/scan@0.1.3 ci --url https://example.com/ --baseline previous --on-missing-baseline warn --severity high
```

### Azure DevOps

A secret pipeline variable `ERSENI_SCAN_TOKEN`; secret variables reach a script only when mapped under `env`.

`azure-pipelines.yml`:

```yaml
trigger:
  - main

pool:
  vmImage: ubuntu-latest

steps:
  - task: UseNode@1
    inputs:
      version: '24.x'
  - script: npx --yes @erseni/scan@0.1.3 ci --url https://example.com/ --baseline previous --on-missing-baseline warn --severity high
    displayName: erseni scan
    env:
      ERSENI_SCAN_TOKEN: $(ERSENI_SCAN_TOKEN)
```

### CircleCI

A project environment variable `ERSENI_SCAN_TOKEN`, or one in a context the job uses.

`.circleci/config.yml`:

```yaml
version: 2.1

jobs:
  erseni-scan:
    docker:
      - image: cimg/node:lts
    steps:
      - run:
          name: erseni scan
          command: npx --yes @erseni/scan@0.1.3 ci --url https://example.com/ --baseline previous --on-missing-baseline warn --severity high

workflows:
  scan:
    jobs:
      - erseni-scan
```

### Travis CI

A repository environment variable `ERSENI_SCAN_TOKEN` with its value hidden in the build log.

`.travis.yml`:

```yaml
language: node_js
node_js:
  - 24
install: skip
script:
  - npx --yes @erseni/scan@0.1.3 ci --url https://example.com/ --baseline previous --on-missing-baseline warn --severity high
```

### Buildkite

A Buildkite secret `ERSENI_SCAN_TOKEN`; the agent needs Node 20 or newer.

`.buildkite/pipeline.yml`:

```yaml
steps:
  - label: erseni scan
    command: npx --yes @erseni/scan@0.1.3 ci --url https://example.com/ --baseline previous --on-missing-baseline warn --severity high
    secrets:
      - ERSENI_SCAN_TOKEN
```

### Bamboo

A plan variable `erseni.scan.secret`; Bamboo masks it and hands it to scripts as `bamboo_erseni_scan_secret`.

`bamboo-specs/bamboo.yml`:

```yaml
---
version: 2
plan:
  project-key: WEB
  key: SCAN
  name: erseni scan
stages:
  - Scan:
      jobs:
        - Scan
Scan:
  docker:
    image: node:24-alpine
  tasks:
    - script:
        interpreter: SHELL
        scripts:
          - ERSENI_SCAN_TOKEN="${bamboo_erseni_scan_secret}" npx --yes @erseni/scan@0.1.3 ci --url https://example.com/ --baseline previous --on-missing-baseline warn --severity high
```

### AWS CodeBuild

The key `token` of the Secrets Manager secret `erseni-scan`; the service role needs permission to read it.

`buildspec.yml`:

```yaml
version: 0.2

env:
  secrets-manager:
    ERSENI_SCAN_TOKEN: erseni-scan:token

phases:
  install:
    runtime-versions:
      nodejs: 24
  build:
    commands:
      - npx --yes @erseni/scan@0.1.3 ci --url https://example.com/ --baseline previous --on-missing-baseline warn --severity high
```

### Google Cloud Build

The Secret Manager secret `erseni-scan-token`; the Cloud Build service account needs the role Secret Manager Secret Accessor.

`cloudbuild.yaml`:

```yaml
steps:
  - name: node:24
    entrypoint: npx
    args: ['--yes', '@erseni/scan@0.1.3', 'ci', '--url', 'https://example.com/', '--baseline', 'previous', '--on-missing-baseline', 'warn', '--severity', 'high']
    secretEnv: ['ERSENI_SCAN_TOKEN']

availableSecrets:
  secretManager:
    - versionName: projects/$PROJECT_ID/secrets/erseni-scan-token/versions/latest
      env: ERSENI_SCAN_TOKEN
```

### Drone and Woodpecker

A repository secret `erseni_scan_token`. Drone reads `.drone.yml`, Woodpecker reads `.woodpecker.yaml`.

`.drone.yml`:

```yaml
kind: pipeline
type: docker
name: erseni-scan

steps:
  - name: erseni-scan
    image: node:24-alpine
    environment:
      ERSENI_SCAN_TOKEN:
        from_secret: erseni_scan_token
    commands:
      - npx --yes @erseni/scan@0.1.3 ci --url https://example.com/ --baseline previous --on-missing-baseline warn --severity high
```

`.woodpecker.yaml`:

```yaml
when:
  - event: push
    branch: main

steps:
  - name: erseni-scan
    image: node:24-alpine
    environment:
      ERSENI_SCAN_TOKEN:
        from_secret: erseni_scan_token
    commands:
      - npx --yes @erseni/scan@0.1.3 ci --url https://example.com/ --baseline previous --on-missing-baseline warn --severity high
```

### Any other CI

Run the script with `ERSENI_SCAN_TOKEN` from the secret store of your CI; its exit code is the exit code of the check.

`erseni-scan.sh`:

```sh
#!/bin/sh
set -eu
: "${ERSENI_SCAN_TOKEN:?Set ERSENI_SCAN_TOKEN from the secret store of your CI}"
npx --yes @erseni/scan@0.1.3 ci --url https://example.com/ --baseline previous --on-missing-baseline warn --severity high
```
## Environment

| Variable | Meaning |
| --- | --- |
| `ERSENI_SCAN_TOKEN` | API token, required |
| `ERSENI_SCAN_SERVER` | server, default `https://scan.erseni.com` |

## Licence

MIT
