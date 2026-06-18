const axios = require('axios');
const config = require('../config/config');

function assertCycodeConfig() {
  if (!config.cycode.clientId) {
    throw new Error('CYCODE_CLIENT_ID is required.');
  }

  if (!config.cycode.clientSecret) {
    throw new Error('CYCODE_CLIENT_SECRET is required.');
  }
}

async function getToken() {
  assertCycodeConfig();

  const response = await axios.post(
    `${config.cycode.baseUrl}${config.cycode.authEndpoint}`,
    {
      clientId: config.cycode.clientId,
      secret: config.cycode.clientSecret
    },
    {
      headers: {
        'Content-Type': 'application/json'
      },
      timeout: 30000
    }
  );

  if (!response.data || !response.data.token) {
    throw new Error('Cycode auth response did not include a token.');
  }

  return response.data.token;
}

function addQueryParam(params, name, value) {
  if (value !== undefined && value !== null && value !== '') {
    params[name] = value;
  }
}

function buildViolationParams(options) {
  const params = {};
  const filters = options || {};

  addQueryParam(params, 'risk_score_min', filters.riskScoreMin || config.cycode.riskScoreMin);
  addQueryParam(params, 'risk_score_max', filters.riskScoreMax || config.cycode.riskScoreMax);
  addQueryParam(params, 'category', filters.category || config.cycode.category);
  addQueryParam(params, 'branches', filters.branches || config.cycode.branches);
  addQueryParam(params, 'repository_ids', filters.repositoryIds || config.cycode.repositoryIds);

  return params;
}

async function getFindings(options) {
  const token = await getToken();

  const client = axios.create({
    baseURL: config.cycode.baseUrl,
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
      Accept: 'application/json'
    },
    timeout: 30000
  });

  const response = await client.get(config.cycode.violationsEndpoint, {
    params: buildViolationParams(options)
  });

  return response.data;
}

module.exports = {
  getToken,
  getFindings
};
