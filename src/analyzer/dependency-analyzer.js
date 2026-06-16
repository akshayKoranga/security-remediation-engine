const fs = require('fs');
const path = require('path');

function readPackageJson(repoPath) {
  const packageJsonPath = path.join(repoPath, 'package.json');

  if (!fs.existsSync(packageJsonPath)) {
    throw new Error(`package.json not found in target repo: ${repoPath}`);
  }

  return JSON.parse(fs.readFileSync(packageJsonPath, 'utf8'));
}

function checkDependency(packageName, repoPath) {
  const packageJson = readPackageJson(repoPath);
  const dependencies = packageJson.dependencies || {};
  const devDependencies = packageJson.devDependencies || {};

  if (dependencies[packageName] || devDependencies[packageName]) {
    return 'direct';
  }

  return 'unknown';
}

module.exports = {
  checkDependency
};
