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
CYCODE_API_KEY=xxxx
CYCODE_BASE_URL=https://api.cycode.com
CYCODE_FINDINGS_ENDPOINT=/findings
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

## File Responsibilities

- `src/config/config.js`: loads environment configuration
- `src/api/cycode-client.js`: fetches raw Cycode findings
- `src/parser/sca-parser.js`: keeps and normalizes SCA findings
- `src/analyzer/dependency-analyzer.js`: checks direct and indirect npm dependencies
- `src/fixer/direct-fixer.js`: updates direct dependencies
- `src/fixer/indirect-fixer.js`: adds npm overrides for indirect dependencies
- `src/validator/angular-validator.js`: runs Angular build validation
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
