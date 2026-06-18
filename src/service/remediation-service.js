const path = require('path');
const config = require('../config/config');
const cycode = require('../api/cycode-client');
const parser = require('../parser/sca-parser');
const analyzer = require('../analyzer/dependency-analyzer');
const directFixer = require('../fixer/direct-fixer');
const indirectFixer = require('../fixer/indirect-fixer');
const validator = require('../validator/angular-validator');

function toList(value) {
  if (!value) {
    return [];
  }

  if (Array.isArray(value)) {
    return value.map((item) => String(item).trim().toLowerCase()).filter(Boolean);
  }

  return String(value)
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
}

function resolveRepoPath(repoPath) {
  const targetRepo = repoPath || config.targetRepo;

  if (!targetRepo) {
    throw new Error('Target repo is required.');
  }

  return path.resolve(targetRepo);
}

function normalizeOptions(options) {
  const input = options || {};

  return {
    repoPath: resolveRepoPath(input.repoPath),
    dryRun: input.dryRun !== false,
    category: input.category || config.cycode.category || 'SCA',
    severities: toList(input.severities || input.severity || config.remediation.severities),
    packages: toList(input.packages || config.remediation.packages),
    dependencyTypes: toList(input.dependencyTypes || input.dependencyType || 'direct,indirect'),
    cycodeFilters: {
      riskScoreMin: input.riskScoreMin,
      riskScoreMax: input.riskScoreMax,
      category: input.category,
      branches: input.branches,
      repositoryIds: input.repositoryIds
    }
  };
}

function shouldSelectVulnerability(vulnerability, options) {
  const category = String(vulnerability.category || '').toLowerCase();
  const severity = String(vulnerability.severity || '').toLowerCase();
  const packageName = String(vulnerability.packageName || '').toLowerCase();

  if (options.category && category && category !== String(options.category).toLowerCase()) {
    return false;
  }

  if (options.severities.length && !options.severities.includes(severity)) {
    return false;
  }

  if (options.packages.length && !options.packages.includes(packageName)) {
    return false;
  }

  return true;
}

function shouldSelectDependencyType(dependencyType, options) {
  if (!options.dependencyTypes.length) {
    return true;
  }

  return options.dependencyTypes.includes(String(dependencyType).toLowerCase());
}

function buildPlanItem(vulnerability, dependencyType, status, reason) {
  return {
    packageName: vulnerability.packageName,
    installedVersion: vulnerability.installedVersion,
    fixedVersion: vulnerability.fixedVersion,
    severity: vulnerability.severity,
    riskScore: vulnerability.riskScore,
    category: vulnerability.category,
    dependencyType,
    cycodeDependencyType: vulnerability.directDependencyHint,
    dependencyPaths: vulnerability.dependencyPaths,
    parentFixingVersions: vulnerability.parentFixingVersions,
    cve: vulnerability.cve,
    ghsa: vulnerability.ghsa,
    repositoryId: vulnerability.repositoryId,
    repositoryName: vulnerability.repositoryName,
    branchName: vulnerability.branchName,
    filePath: vulnerability.filePath,
    lockFilePath: vulnerability.lockFilePath,
    scannerRemediable: vulnerability.scannerRemediable,
    hasFixSuggestion: vulnerability.hasFixSuggestion,
    fixStrategy: dependencyType === 'direct' ? 'npm install package@fixedVersion' : 'npm overrides',
    status,
    reason
  };
}

async function createPlan(options) {
  const normalized = normalizeOptions(options);

  if (String(normalized.category).toUpperCase() !== 'SCA') {
    return {
      mode: 'preview',
      category: normalized.category,
      repoPath: normalized.repoPath,
      summary: {
        total: 0,
        shouldFix: 0,
        skipped: 0
      },
      items: [],
      message: 'Only SCA remediation is implemented right now. Other categories are reserved for future support.'
    };
  }

  const rawFindings = await cycode.getFindings(normalized.cycodeFilters);
  const vulnerabilities = parser
    .parseFindings(rawFindings)
    .filter((vulnerability) => shouldSelectVulnerability(vulnerability, normalized));

  const items = vulnerabilities.map((vulnerability) => {
    const dependencyType = analyzer.checkDependency(vulnerability.packageName, normalized.repoPath);

    if (dependencyType === 'unknown') {
      return buildPlanItem(vulnerability, dependencyType, 'skipped', 'Package not found in package.json or package-lock.json.');
    }

    if (!shouldSelectDependencyType(dependencyType, normalized)) {
      return buildPlanItem(vulnerability, dependencyType, 'skipped', `Dependency type ${dependencyType} is not selected.`);
    }

    return buildPlanItem(vulnerability, dependencyType, 'should_fix', `${dependencyType} dependency can be remediated.`);
  });

  return {
    mode: 'preview',
    category: normalized.category,
    repoPath: normalized.repoPath,
    filters: {
      severities: normalized.severities,
      packages: normalized.packages,
      dependencyTypes: normalized.dependencyTypes
    },
    summary: {
      total: items.length,
      shouldFix: items.filter((item) => item.status === 'should_fix').length,
      skipped: items.filter((item) => item.status === 'skipped').length
    },
    items
  };
}

async function runRemediation(options) {
  const normalized = normalizeOptions({
    ...(options || {}),
    dryRun: false
  });
  const plan = await createPlan(normalized);
  const results = [];

  for (const item of plan.items) {
    if (item.status !== 'should_fix') {
      results.push(item);
      continue;
    }

    try {
      if (item.dependencyType === 'direct') {
        directFixer.fix(item.packageName, item.fixedVersion, normalized.repoPath);
      } else if (item.dependencyType === 'indirect') {
        indirectFixer.fix(item.packageName, item.fixedVersion, normalized.repoPath);
      }

      validator.validate(normalized.repoPath);

      results.push({
        ...item,
        status: 'fixed',
        reason: 'Dependency updated and build validation passed.'
      });
    } catch (error) {
      results.push({
        ...item,
        status: 'failed',
        reason: error.message
      });
    }
  }

  return {
    mode: 'run',
    category: plan.category,
    repoPath: plan.repoPath,
    summary: {
      total: results.length,
      fixed: results.filter((item) => item.status === 'fixed').length,
      failed: results.filter((item) => item.status === 'failed').length,
      skipped: results.filter((item) => item.status === 'skipped').length
    },
    items: results
  };
}

module.exports = {
  createPlan,
  runRemediation,
  toList
};
