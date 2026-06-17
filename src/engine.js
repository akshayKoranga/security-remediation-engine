const path = require('path');
const config = require('./config/config');
const cycode = require('./api/cycode-client');
const parser = require('./parser/sca-parser');
const analyzer = require('./analyzer/dependency-analyzer');
const directFixer = require('./fixer/direct-fixer');
const indirectFixer = require('./fixer/indirect-fixer');
const validator = require('./validator/angular-validator');

function getArgValue(name) {
  const index = process.argv.indexOf(name);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

function toList(value) {
  if (!value) {
    return [];
  }

  return value
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
}

function getRepoPath() {
  const repoFromArg = getArgValue('--repo');
  const repoPath = repoFromArg || config.targetRepo;

  if (!repoPath) {
    throw new Error('Target repo is required. Pass --repo /path/to/angular-app or set TARGET_REPO.');
  }

  return path.resolve(repoPath);
}

function getFilters() {
  return {
    severities: toList(getArgValue('--severity') || config.remediation.severities),
    packages: toList(getArgValue('--packages') || config.remediation.packages)
  };
}

function shouldRemediate(vulnerability, filters) {
  const severity = String(vulnerability.severity || '').toLowerCase();
  const packageName = String(vulnerability.packageName || '').toLowerCase();

  if (filters.severities.length && !filters.severities.includes(severity)) {
    return false;
  }

  if (filters.packages.length && !filters.packages.includes(packageName)) {
    return false;
  }

  return true;
}

async function run() {
  const repoPath = getRepoPath();
  const filters = getFilters();

  console.log(`Target repo: ${repoPath}`);
  console.log(`Severity filter: ${filters.severities.join(', ') || 'all'}`);
  console.log(`Package filter: ${filters.packages.join(', ') || 'all'}`);
  console.log('Fetching Cycode findings');

  const rawFindings = await cycode.getFindings();
  const vulnerabilities = parser
    .parseFindings(rawFindings)
    .filter((vulnerability) => shouldRemediate(vulnerability, filters));

  console.log(`Selected ${vulnerabilities.length} SCA vulnerabilities for remediation`);

  for (const vulnerability of vulnerabilities) {
    const dependencyType = analyzer.checkDependency(vulnerability.packageName, repoPath);

    if (dependencyType === 'unknown') {
      console.log(`Skipping ${vulnerability.packageName}: not found in package.json or package-lock.json`);
      continue;
    }

    try {
      if (dependencyType === 'direct') {
        directFixer.fix(vulnerability.packageName, vulnerability.fixedVersion, repoPath);
      } else {
        indirectFixer.fix(vulnerability.packageName, vulnerability.fixedVersion, repoPath);
      }

      validator.validate(repoPath);
      console.log(`Success: ${vulnerability.packageName} updated to ${vulnerability.fixedVersion} (${dependencyType})`);
    } catch (error) {
      console.error(`Failed: ${vulnerability.packageName} could not be remediated`);
      console.error(error.message);
    }
  }
}

run().catch((error) => {
  console.error('Security remediation engine failed');
  console.error(error.message);
  process.exit(1);
});
