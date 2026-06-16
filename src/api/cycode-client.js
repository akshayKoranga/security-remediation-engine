const axios = require('axios');
const config = require('../config/config');

async function getFindings() {
  if (!config.cycode.apiKey) {
    throw new Error('CYCODE_API_KEY is required.');
  }

  const client = axios.create({
    baseURL: config.cycode.baseUrl,
    headers: {
      Authorization: `Bearer ${config.cycode.apiKey}`,
      Accept: 'application/json'
    },
    timeout: 30000
  });

  const response = await client.get(config.cycode.findingsEndpoint);
  return response.data;
}

module.exports = {
  getFindings
};
