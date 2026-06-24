const axios = require('axios');
const config = require('../config/config');

function assertCycodeConfig() {
  if (!config.cycode.clientId) {
    throw new Error('CYCODE_CLIENT_ID is required.');
  }

  if (!config.cycode.clientSecret) {
    throw new Error('CYCODE_CLIENT_SECRET is required.');
  }

  if (config.cycode.clientId === 'xxxx' || config.cycode.clientSecret === 'xxxx') {
    throw new Error('Cycode credentials still use placeholder values. Update CYCODE_CLIENT_ID and CYCODE_CLIENT_SECRET in .env.');
  }
}

async function getToken() {
  assertCycodeConfig();
  try {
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

    const token = extractToken(response.data);
    if (!token) {
      throw new Error(`Cycode auth response did not include a supported token field. Keys: ${Object.keys(response.data || {}).join(', ')}`);
    }

    return normalizeToken(token);
  } catch (error) {
    throw new Error(formatAxiosError(error, 'Cycode auth failed'));
  }
}

function extractToken(data) {
  if (!data) {
    return undefined;
  }

  return data.token ||
    data.accessToken ||
    data.access_token ||
    data.jwt ||
    (data.data && (data.data.token || data.data.accessToken || data.data.access_token || data.data.jwt));
}

function normalizeToken(token) {
  return String(token).replace(/^Bearer\s+/i, '').trim();
}

function formatAxiosError(error, fallbackMessage) {
  if (error.response) {
    const responseData = typeof error.response.data === 'string'
      ? error.response.data
      : JSON.stringify(error.response.data);

    return `${fallbackMessage}: HTTP ${error.response.status} ${responseData}`;
  }

  return `${fallbackMessage}: ${error.message}`;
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
  
  // Pagination parameters
  const pageSize = filters.pageSize || config.cycode.pageSize || 50;
  const page = filters.page || config.cycode.page || 1;
  addQueryParam(params, 'page', page);
  addQueryParam(params, 'page_size', pageSize);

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

  try {
    const response = await client.get(config.cycode.violationsEndpoint, {
      params: buildViolationParams(options)
    });

    return {
      findings: response.data.data || response.data,
      pagination: {
        page: response.data.page || 1,
        pageSize: response.data.page_size || response.data.pageSize || 50,
        total: response.data.total || 0,
        hasNextPage: response.data.has_next_page || response.data.hasNextPage || false
      }
    };
  } catch (error) {
    throw new Error(formatAxiosError(error, 'Cycode violations fetch failed'));
  }
}

async function checkAuth() {
  const token = await getToken();

  return {
    status: 'ok',
    baseUrl: config.cycode.baseUrl,
    authEndpoint: config.cycode.authEndpoint,
    tokenReceived: Boolean(token),
    tokenLength: token.length,
    tokenLooksLikeJwt: token.split('.').length === 3
  };
}

function getConfigStatus() {
  return {
    baseUrl: config.cycode.baseUrl,
    authEndpoint: config.cycode.authEndpoint,
    violationsEndpoint: config.cycode.violationsEndpoint,
    clientIdConfigured: Boolean(config.cycode.clientId),
    clientSecretConfigured: Boolean(config.cycode.clientSecret),
    clientIdLooksPlaceholder: config.cycode.clientId === 'xxxx',
    clientSecretLooksPlaceholder: config.cycode.clientSecret === 'xxxx',
    usingAppHost: config.cycode.baseUrl.includes('app.')
  };
}

module.exports = {
  getToken,
  getFindings,
  checkAuth,
  getConfigStatus
};
