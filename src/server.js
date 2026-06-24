const express = require('express');
const config = require('./config/config');
const cycode = require('./api/cycode-client');
const remediationService = require('./service/remediation-service');

const app = express();
const port = process.env.PORT || 3000;

app.use(express.json());

// Middleware to validate Cycode token
async function validateCycodeToken(req, res, next) {
  try {
    await cycode.getToken();
    next();
  } catch (error) {
    res.status(401).json({
      status: 'error',
      message: 'Cycode token validation failed: ' + error.message
    });
  }
}

app.get('/health', (req, res) => {
  res.json({
    status: 'ok'
  });
});

app.get('/cycode/auth-check', async (req, res) => {
  try {
    const result = await cycode.checkAuth();
    res.json(result);
  } catch (error) {
    res.status(400).json({
      status: 'error',
      message: error.message
    });
  }
});

app.get('/cycode/config-check', (req, res) => {
  res.json(cycode.getConfigStatus());
});

app.post('/remediations/preview', validateCycodeToken, async (req, res) => {
  try {
    const result = await remediationService.createPlan(req.body);
    res.json(result);
  } catch (error) {
    res.status(400).json({
      status: 'error',
      message: error.message
    });
  }
});

app.post('/remediations/run', validateCycodeToken, async (req, res) => {
  try {
    const result = await remediationService.runRemediation(req.body);
    res.json(result);
  } catch (error) {
    res.status(400).json({
      status: 'error',
      message: error.message
    });
  }
});

app.listen(port, () => {
  console.log(`Security remediation API listening on port ${port}`);
  console.log(`Default category: ${config.cycode.category}`);
});
