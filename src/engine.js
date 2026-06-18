const config = require('./config/config');
const remediationService = require('./service/remediation-service');

function getArgValue(name) {
  const index = process.argv.indexOf(name);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

function getOptions() {
  return {
    repoPath: getArgValue('--repo') || config.targetRepo,
    category: getArgValue('--category'),
    severities: getArgValue('--severity') || config.remediation.severities,
    packages: getArgValue('--packages') || config.remediation.packages,
    dependencyTypes: getArgValue('--dependency-types') || 'direct,indirect',
    riskScoreMin: getArgValue('--risk-score-min'),
    riskScoreMax: getArgValue('--risk-score-max'),
    branches: getArgValue('--branches'),
    repositoryIds: getArgValue('--repository-ids'),
    dryRun: process.argv.includes('--dry-run')
  };
}

async function run() {
  const options = getOptions();
  const result = options.dryRun
    ? await remediationService.createPlan(options)
    : await remediationService.runRemediation(options);

  console.log(JSON.stringify(result, null, 2));
}

run().catch((error) => {
  console.error('Security remediation engine failed');
  console.error(error.message);
  process.exit(1);
});
