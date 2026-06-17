const path = require('path');
require('dotenv').config({
  path: path.resolve(__dirname, '../../.env')
});

module.exports = {
  cycode: {
    apiKey: process.env.CYCODE_API_KEY,
    baseUrl: process.env.CYCODE_BASE_URL || 'https://api.cycode.com',
    findingsEndpoint: process.env.CYCODE_FINDINGS_ENDPOINT || '/findings'
  },
  targetRepo: process.env.TARGET_REPO,
  remediation: {
    severities: process.env.REMEDIATE_SEVERITIES,
    packages: process.env.REMEDIATE_PACKAGES
  }
};
