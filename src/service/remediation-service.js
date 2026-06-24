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
    page: input.page || 1,
    pageSize: input.pageSize || 50,
    fetchAllPages: input.fetchAllPages === true,
    cycodeFilters: {
      riskScoreMin: input.riskScoreMin,
      riskScoreMax: input.riskScoreMax,
      category: input.category,
      branches: input.branches,
      repositoryIds: input.repositoryIds,
      page: input.page || 1,
      pageSize: input.pageSize || 50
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

async function fetchAllFindings(cycodeFilters, options) {
  const allFindings = [];
  let currentPage = options.page || 1;
  let hasMorePages = true;

  while (hasMorePages) {
    const filterWithPagination = {
      ...cycodeFilters,
      page: currentPage,
      pageSize: options.pageSize || 50
    };

    const response = await cycode.getFindings(filterWithPagination);
    const findings = response.findings || response;
    const pagination = response.pagination || {};

    allFindings.push(...findings);

    if (!options.fetchAllPages || !pagination.hasNextPage) {
      hasMorePages = false;
    } else {
      currentPage += 1;
    }
  }

  return allFindings;
}

async function createPlan(options) {
  const normalized = normalizeOptions(options);

  if (String(normalized.category).toUpperCase() !== 'SCA') {
    return {
      mode: 'preview',
      category: normalized.category,
      summary: {
        total: 0
      },
      findings: [],
      pagination: {
        page: 1,
        pageSize: normalized.pageSize,
        hasNextPage: false
      },
      message: 'Only SCA remediation is implemented right now. Other categories are reserved for future support.'
    };
  }

  // Fetch findings from Cycode API
  const response = await fetchAllFindings(normalized.cycodeFilters, normalized);
  
  // Parse findings only - no analysis, no filtering, no planning
  const parsedFindings = parser.parseFindings(response);

  return {
    mode: 'preview',
    category: normalized.category,
    summary: {
      total: parsedFindings.length
    },
    findings: parsedFindings,
    pagination: {
      page: normalized.page,
      pageSize: normalized.pageSize,
      hasNextPage: normalized.fetchAllPages ? false : true,
      fetchAllPages: normalized.fetchAllPages
    },
    message: 'Preview mode - findings parsed from Cycode API without any modifications.'
  };
}

async function runRemediation(options) {
  const normalized = normalizeOptions({
    ...(options || {}),
    dryRun: false
  });

  if (String(normalized.category).toUpperCase() !== 'SCA') {
    return {
      mode: 'run',
      category: normalized.category,
      summary: {
        total: 0,
        fixed: 0,
        failed: 0,
        skipped: 0
      },
      items: [],
      message: 'Only SCA remediation is implemented right now. Other categories are reserved for future support.'
    };
  }

  // Fetch and parse findings
  const rawFindings = await fetchAllFindings(normalized.cycodeFilters, normalized);
  const vulnerabilities = parser
    .parseFindings(rawFindings)
    .filter((vulnerability) => shouldSelectVulnerability(vulnerability, normalized));

  // Analyze dependencies and build plan items for execution
  const planItems = vulnerabilities.map((vulnerability) => {
    const dependencyType = analyzer.checkDependency(vulnerability.packageName, normalized.repoPath);

    if (dependencyType === 'unknown') {
      return buildPlanItem(vulnerability, dependencyType, 'skipped', 'Package not found in package.json or package-lock.json.');
    }

    if (!shouldSelectDependencyType(dependencyType, normalized)) {
      return buildPlanItem(vulnerability, dependencyType, 'skipped', `Dependency type ${dependencyType} is not selected.`);
    }

    return buildPlanItem(vulnerability, dependencyType, 'can_fix', `${dependencyType} dependency can be remediated.`);
  });

  // Execute fixes
  const results = [];

  for (const item of planItems) {
    if (item.status !== 'can_fix') {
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
    category: normalized.category,
    summary: {
      total: results.length,
      fixed: results.filter((item) => item.status === 'fixed').length,
      failed: results.filter((item) => item.status === 'failed').length,
      skipped: results.filter((item) => item.status === 'skipped').length
    },
    items: results,
    message: 'Remediation run complete.'
  };
}

module.exports = {
  createPlan,
  runRemediation,
  toList
};
