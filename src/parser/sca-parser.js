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

  return [];
}

function pickFirst(source, keys) {
  for (const key of keys) {
    if (source && source[key]) {
      return source[key];
    }
  }

  return undefined;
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
    .map((finding) => ({
      packageName: pickFirst(finding, ['packageName', 'package', 'dependencyName', 'componentName']),
      installedVersion: pickFirst(finding, ['installedVersion', 'currentVersion', 'version']),
      fixedVersion: pickFirst(finding, ['fixedVersion', 'recommendedVersion', 'upgradeVersion']),
      severity: pickFirst(finding, ['severity', 'riskSeverity']) || 'unknown'
    }))
    .filter((finding) => finding.packageName && finding.fixedVersion);
}

module.exports = {
  parseFindings
};
