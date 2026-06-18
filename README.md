# Security Remediation Engine

Standalone internal automation tool for remediating security findings in a separate target repository.

## V1 Scope

V1 only handles SCA vulnerabilities for JavaScript/TypeScript Angular projects using npm.

It does this:

- Fetch SCA findings from Cycode
- Normalize findings into a small internal shape
- Filter findings by severity and package name
- Check whether the vulnerable npm package is direct or indirect
- Update direct dependencies with `npm install package@version`
- Update indirect dependencies with npm `overrides`
- Run `npm run build` in the target Angular repo
- Print success or failure

It does not do this yet:

- Rollback
- Git branches, commits, or pull requests
- CI/CD integration
- SAST, Secrets, IaC, or container remediation
- AI/LLM-based remediation

## Architecture

This repo must stay separate from the application it remediates.

Example:

```text
security-remediation-engine/   <- this tool
enterprise-angular-app/        <- target repo
```

The tool operates against a target repo path:

```bash
node src/engine.js --repo /absolute/path/to/angular-app
```

## Setup

Install dependencies:

```bash
npm install
```

Create `.env`:

```env
CYCODE_API_URL=api.eu.cycode.com
CYCODE_CLIENT_ID=xxxx
CYCODE_CLIENT_SECRET=xxxx
CYCODE_VIOLATIONS_ENDPOINT=/v4/violations
CYCODE_RISK_SCORE_MIN=70
CYCODE_RISK_SCORE_MAX=100
CYCODE_CATEGORY=SCA
CYCODE_BRANCHES=main
CYCODE_REPOSITORY_IDS=R_kgDOQQ_VpA
TARGET_REPO=/absolute/path/to/angular-project
REMEDIATE_SEVERITIES=critical,high
REMEDIATE_PACKAGES=
```

Run:

```bash
npm start
```

Or pass the target repo directly:

```bash
node src/engine.js --repo /absolute/path/to/angular-app
```

Start the API server:

```bash
npm run api
```

Start the API server with auto-restart while developing:

```bash
npm run dev:api
```

Run the CLI with auto-restart while developing:

```bash
npm run dev:engine -- --repo /absolute/path/to/angular-app --dry-run
```

Health check:

```bash
curl http://localhost:3000/health
```

Run only critical and high findings:

```bash
node src/engine.js --repo /absolute/path/to/angular-app --severity critical,high
```

Run only selected packages:

```bash
node src/engine.js --repo /absolute/path/to/angular-app --packages lodash,minimist
```

Run selected severities and packages together:

```bash
node src/engine.js --repo /absolute/path/to/angular-app --severity high,critical --packages lodash,minimist
```

Run only direct dependency fixes:

```bash
node src/engine.js --repo /absolute/path/to/angular-app --dependency-types direct
```

Preview from CLI without changing files:

```bash
node src/engine.js --repo /absolute/path/to/angular-app --dry-run
```

Pass Cycode violation API filters directly:

```bash
node src/engine.js \
  --repo /absolute/path/to/angular-app \
  --risk-score-min 70 \
  --risk-score-max 100 \
  --category SCA \
  --branches main \
  --repository-ids R_kgDOQQ_VpA
```

## Cycode API Flow

Use the Cycode API host, not the Cycode web app host.

For example, your browser may use:

```text
https://app.eu.cycode.com
```

But API calls should use the API domain from Cycode docs/admin settings, for example:

```env
CYCODE_API_URL=api.eu.cycode.com
```

For this tenant, the working API host is:

```env
CYCODE_API_URL=api.eu.cycode.com
```

Do not use `https://app.eu.cycode.com` as the API base. That is the browser app host, not the API host for these calls.

The tool first requests a token:

```text
POST https://{CYCODE_API_URL}/api/v1/auth/api-token
```

Request body:

```json
{
  "clientId": "CYCODE_CLIENT_ID",
  "secret": "CYCODE_CLIENT_SECRET"
}
```

Then it fetches SCA violations:

```text
GET https://{CYCODE_API_URL}/v4/violations
```

Supported query params:

- `risk_score_min`
- `risk_score_max`
- `category`
- `branches`
- `repository_ids`

## Remediation API

Use preview when you want to know what should be fixed before changing the target repo:

```bash
curl -X POST http://localhost:3000/remediations/preview \
  -H "Content-Type: application/json" \
  -d '{
    "repoPath": "/absolute/path/to/angular-app",
    "category": "SCA",
    "riskScoreMin": 70,
    "riskScoreMax": 100,
    "branches": "main",
    "repositoryIds": ""repo-id,
    "severities": ["critical", "high"],
    "dependencyTypes": ["direct", "indirect"]
  }'
```

Preview response shows what the engine would fix:

```json
{
  "mode": "preview",
  "category": "SCA",
  "summary": {
    "total": 3,
    "shouldFix": 2,
    "skipped": 1
  },
  "items": [
    {
      "packageName": "lodash",
      "fixedVersion": "4.17.21",
      "severity": "high",
      "category": "SCA",
      "dependencyType": "direct",
      "status": "should_fix"
    }
  ]
}
```

Run remediation when you want the tool to update the target repo:

```bash
curl -X POST http://localhost:3000/remediations/run \
  -H "Content-Type: application/json" \
  -d '{
    "repoPath": "/absolute/path/to/angular-app",
    "category": "SCA",
    "riskScoreMin": 70,
    "riskScoreMax": 100,
    "branches": "main",
    "repositoryIds": "R_kgDOQQ_VpA",
    "severities": ["critical", "high"],
    "dependencyTypes": ["direct"]
  }'
```

`category` is included now for future expansion. Only `SCA` can be remediated today. `SAST`, `Secrets`, `IaC`, and container categories should return as future unsupported categories until their fixers exist.

`dependencyTypes` controls what kind of SCA dependency should be fixed:

- `direct`: package exists in `dependencies` or `devDependencies`
- `indirect`: package exists only through `package-lock.json` and is fixed using npm `overrides`
- `["direct", "indirect"]`: allow both

## Internal Finding Shape

The parser normalizes Cycode findings to:

```js
[
  {
    packageName: 'lodash',
    installedVersion: '4.17.10',
    fixedVersion: '4.17.21',
    severity: 'high'
  }
]
```

For Cycode `/v4/violations`, the important SCA fields are read from:

- Package name: `detection_details.alert.affected_package_name`
- Installed version: `detection_details.alert.vulnerable_requirements`
- Fixed version: `detection_details.alert.first_patched_version`
- Dependency path: `detection_details.alert.dependency_paths` or `detection_details.dependency_paths`
- Direct/indirect hint: `is_direct_dependency` or `detection_details.alert.is_direct_dependency`
- Parent package suggestions: `detection_details.parent_fixing_version`

Example from Cycode:

```json
{
  "packageName": "protobufjs",
  "installedVersion": "7.5.5",
  "fixedVersion": "7.6.1",
  "dependencyType": "indirect"
}
```

For indirect dependencies, the engine uses the fixed package version from `first_patched_version` and applies it with npm `overrides`.

## File Responsibilities

- `src/config/config.js`: loads environment configuration
- `src/api/cycode-client.js`: gets a Cycode token and fetches raw Cycode violations
- `src/parser/sca-parser.js`: keeps and normalizes SCA findings
- `src/analyzer/dependency-analyzer.js`: checks direct and indirect npm dependencies
- `src/fixer/direct-fixer.js`: updates direct dependencies
- `src/fixer/indirect-fixer.js`: adds npm overrides for indirect dependencies
- `src/validator/angular-validator.js`: runs Angular build validation
- `src/service/remediation-service.js`: creates preview plans and runs remediation
- `src/server.js`: exposes the remediation API
- `src/engine.js`: orchestrates the V1 flow

## Direct vs Indirect Fixes

Direct dependency example:

```json
{
  "dependencies": {
    "lodash": "4.17.10"
  }
}
```

If Cycode reports `lodash`, the tool runs:

```bash
npm install lodash@4.17.21
```

Indirect dependency example:

```text
your-app -> some-package -> vulnerable-package
```

If `vulnerable-package` is found in `package-lock.json` but not directly in `package.json`, the tool adds:

```json
{
  "overrides": {
    "vulnerable-package": "1.2.3"
  }
}
```

Then it runs:

```bash
npm install
```

This is npm's standard way to force a transitive dependency version.

## Future Direction

Keep V1 small. Future versions can add:

- V3: git branch creation
- V4: commit and pull request creation
- V5: CI/CD integration
- V6: SAST remediation
- V7: Secrets remediation
- V8: IaC remediation
- V9: container vulnerability remediation

When these are needed, the architecture can grow toward adapters, remediators, validators, git integrations, and optional AI support. Do not add those folders until the product needs them.
