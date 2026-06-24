const path = require('path');
require('dotenv').config({
  path: path.resolve(__dirname, '../../.env')
});

function getCycodeBaseUrl() {
  const apiUrl = process.env.CYCODE_API_URL || process.env.CYCODE_BASE_URL || 'api.eu.cycode.com';

  if (apiUrl.startsWith('http://') || apiUrl.startsWith('https://')) {
    return apiUrl;
  }

  return `https://${apiUrl}`;
}

module.exports = {
  cycode: {
    clientId: process.env.CYCODE_CLIENT_ID,
    clientSecret: process.env.CYCODE_CLIENT_SECRET,
    baseUrl: getCycodeBaseUrl(),
    authEndpoint: process.env.CYCODE_AUTH_ENDPOINT || '/api/v1/auth/api-token',
    violationsEndpoint: process.env.CYCODE_VIOLATIONS_ENDPOINT || '/v4/violations',
    riskScoreMin: process.env.CYCODE_RISK_SCORE_MIN,
    riskScoreMax: process.env.CYCODE_RISK_SCORE_MAX,
    category: process.env.CYCODE_CATEGORY || 'SCA',
    branches: process.env.CYCODE_BRANCHES,
    repositoryIds: process.env.CYCODE_REPOSITORY_IDS,
    pageSize: parseInt(process.env.CYCODE_PAGE_SIZE || '50', 10),
    page: parseInt(process.env.CYCODE_PAGE || '1', 10)
  },
  targetRepo: process.env.TARGET_REPO,
  remediation: {
    severities: process.env.REMEDIATE_SEVERITIES,
    packages: process.env.REMEDIATE_PACKAGES
  }
};
