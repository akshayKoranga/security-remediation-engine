const path = require('path');
const config = require('./config/config');
const cycode = require('./api/cycode-client');
const parser = require('./parser/sca-parser');
const analyzer = require('./analyzer/dependency-analyzer');
const fixer = require('./fixer/direct-fixer');
const validator = require('./validator/angular-validator');

function getRepoPath() {
  const repoArgIndex = process.argv.indexOf('--repo');
  const repoFromArg = repoArgIndex >= 0 ? process.argv[repoArgIndex + 1] : undefined;
  const repoPath = repoFromArg || config.targetRepo;

  if (!repoPath) {
    throw new Error('Target repo is required. Pass --repo /path/to/angular-app or set TARGET_REPO.');
  }

  return path.resolve(repoPath);
}

async function run() {
  const repoPath = getRepoPath();

  console.log(`Target repo: ${repoPath}`);
  console.log('Fetching Cycode findings');

  const rawFindings = await cycode.getFindings();
  const vulnerabilities = parser.parseFindings(rawFindings);

  console.log(`Parsed ${vulnerabilities.length} SCA vulnerabilities`);

  for (const vulnerability of vulnerabilities) {
    const dependencyType = analyzer.checkDependency(vulnerability.packageName, repoPath);

    if (dependencyType !== 'direct') {
      console.log(`Skipping ${vulnerability.packageName}: not a direct dependency`);
      continue;
    }

    try {
      fixer.fix(vulnerability.packageName, vulnerability.fixedVersion, repoPath);
      validator.validate(repoPath);
      console.log(`Success: ${vulnerability.packageName} updated to ${vulnerability.fixedVersion}`);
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
