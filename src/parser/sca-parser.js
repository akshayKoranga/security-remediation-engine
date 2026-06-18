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

    if (value !== undefined && value !== null && value !== '') {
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
    pickFirst(finding, [
      'source_policy_type',
      'category',
      'type',
      'findingType',
      'finding_type',
      'scannerType',
      'scanner_type'
    ]) || ''
  ).toLowerCase();

  return type === 'sca' || type.includes('sca') || type.includes('software composition');
}

function normalizeDependencyType(isDirectDependency) {
  if (isDirectDependency === true || String(isDirectDependency).toLowerCase() === 'yes') {
    return 'direct';
  }

  if (isDirectDependency === false || String(isDirectDependency).toLowerCase() === 'no') {
    return 'indirect';
  }

  return undefined;
}

function parseFindings(rawFindings) {
  return getArray(rawFindings)
    .filter(isScaFinding)
    .map((finding) => {
      const riskScore = pickFirst(finding, ['riskScore', 'risk_score']);
      const category = pickFirst(finding, [
        'source_policy_type',
        'category',
        'type',
        'findingType',
        'finding_type',
        'scannerType',
        'scanner_type'
      ]) || 'SCA';
      const directDependencyHint = normalizeDependencyType(pickFirst(finding, [
        'is_direct_dependency',
        'is_direct_dependency_str',
        'detection_details.alert.is_direct_dependency',
        'detection_details.alert.is_direct_dependency_str'
      ]));

      return {
        category,
        packageName: pickFirst(finding, [
          'detection_details.alert.affected_package_name',
          'detection_details.vulnerable_component',
          'detection_details.package_name',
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
          'detection_details.alert.vulnerable_requirements',
          'detection_details.vulnerable_component_version',
          'detection_details.package_version',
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
          'detection_details.alert.first_patched_version',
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
        severity: pickFirst(finding, [
          'risk_score_severity',
          'severity',
          'detection_details.advisory_severity',
          'detection_details.alert.severity',
          'riskSeverity',
          'risk_severity'
        ]) ||
          severityFromRiskScore(riskScore) ||
          'unknown',
        riskScore,
        cve: pickFirst(finding, [
          'detection_details.alert.cve_identifier',
          'detection_details.vulnerability_id',
          'vulnerability_id'
        ]),
        ghsa: pickFirst(finding, [
          'detection_details.alert.ghsa_identifier',
          'ghsa_identifier'
        ]),
        dependencyPaths: pickFirst(finding, [
          'dependency_paths',
          'detection_details.dependency_paths',
          'detection_details.alert.dependency_paths'
        ]),
        directDependencyHint,
        parentFixingVersions: pickFirst(finding, [
          'detection_details.parent_fixing_version',
          'parent_fixing_version'
        ]) || [],
        repositoryId: pickFirst(finding, [
          'source_entity_id',
          'detection_details.repository_id',
          'repository_id'
        ]),
        repositoryName: pickFirst(finding, [
          'source_entity_name',
          'detection_details.repository_name',
          'repository_name'
        ]),
        branchName: pickFirst(finding, [
          'detection_details.branch_name',
          'branch_name'
        ]),
        filePath: pickFirst(finding, [
          'file_path',
          'detection_details.file_path',
          'detection_details.alert.file_path'
        ]),
        lockFilePath: pickFirst(finding, [
          'detection_details.alert.lock_file_path'
        ]),
        scannerRemediable: pickFirst(finding, ['remediable']),
        hasFixSuggestion: pickFirst(finding, [
          'detection_details.has_fix_suggestion',
          'has_fix_suggestion'
        ])
      };
    })
    .filter((finding) => finding.packageName && finding.fixedVersion);
}

module.exports = {
  parseFindings
};
