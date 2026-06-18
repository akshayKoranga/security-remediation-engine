function getArray(rawFindings) {
  if (Array.isArray(rawFindings)) {
    return rawFindings;
  }

  if (rawFindings && Array.isArray(rawFindings.findings)) {
    return rawFindings.findings;
  }

  if (rawFindings && Array.isArray(rawFindings.data)) {
    return rawFindings.data;
  }

  if (rawFindings && Array.isArray(rawFindings.violations)) {
    return rawFindings.violations;
  }

  if (rawFindings && Array.isArray(rawFindings.items)) {
    return rawFindings.items;
  }

  if (rawFindings && Array.isArray(rawFindings.results)) {
    return rawFindings.results;
  }

  return [];
}

function getValue(source, key) {
  return key.split('.').reduce((current, part) => {
    if (!current) {
      return undefined;
    }

    return current[part];
  }, source);
}

function pickFirst(source, keys) {
  for (const key of keys) {
    const value = getValue(source, key);

    if (value) {
      return value;
    }
  }

  return undefined;
}

function severityFromRiskScore(riskScore) {
  const score = Number(riskScore);

  if (Number.isNaN(score)) {
    return undefined;
  }

  if (score >= 90) {
    return 'critical';
  }

  if (score >= 70) {
    return 'high';
  }

  if (score >= 40) {
    return 'medium';
  }

  return 'low';
}

function isScaFinding(finding) {
  const type = String(
    pickFirst(finding, ['type', 'category', 'findingType', 'scannerType']) || ''
  ).toLowerCase();

  return type === 'sca' || type.includes('sca') || type.includes('software composition');
}

function parseFindings(rawFindings) {
  return getArray(rawFindings)
    .filter(isScaFinding)
    .map((finding) => {
      const riskScore = pickFirst(finding, ['riskScore', 'risk_score']);
      const category = pickFirst(finding, ['category', 'type', 'findingType', 'finding_type', 'scannerType', 'scanner_type']) || 'SCA';

      return {
        category,
        packageName: pickFirst(finding, [
          'packageName',
          'package_name',
          'package',
          'dependencyName',
          'dependency_name',
          'componentName',
          'component_name',
          'dependency.name',
          'component.name',
          'details.packageName',
          'details.package_name'
        ]),
        installedVersion: pickFirst(finding, [
          'installedVersion',
          'installed_version',
          'currentVersion',
          'current_version',
          'version',
          'dependency.version',
          'details.installedVersion',
          'details.installed_version'
        ]),
        fixedVersion: pickFirst(finding, [
          'fixedVersion',
          'fixed_version',
          'recommendedVersion',
          'recommended_version',
          'upgradeVersion',
          'upgrade_version',
          'remediation.fixedVersion',
          'remediation.fixed_version',
          'details.fixedVersion',
          'details.fixed_version'
        ]),
        severity: pickFirst(finding, ['severity', 'riskSeverity', 'risk_severity']) ||
          severityFromRiskScore(riskScore) ||
          'unknown'
      };
    })
    .filter((finding) => finding.packageName && finding.fixedVersion);
}

module.exports = {
  parseFindings
};
