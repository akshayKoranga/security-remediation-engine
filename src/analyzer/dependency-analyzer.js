const fs = require('fs');
const path = require('path');

function readPackageJson(repoPath) {
  const packageJsonPath = path.join(repoPath, 'package.json');

  if (!fs.existsSync(packageJsonPath)) {
    throw new Error(`package.json not found in target repo: ${repoPath}`);
  }

  return JSON.parse(fs.readFileSync(packageJsonPath, 'utf8'));
}

function packageExistsInLock(packageName, repoPath) {
  const packageLockPath = path.join(repoPath, 'package-lock.json');

  if (!fs.existsSync(packageLockPath)) {
    return false;
  }

  const packageLock = JSON.parse(fs.readFileSync(packageLockPath, 'utf8'));
  const packages = packageLock.packages || {};
  const lockPath = `node_modules/${packageName}`;

  if (packages[lockPath]) {
    return true;
  }

  const dependencies = packageLock.dependencies || {};
  return Boolean(dependencies[packageName]);
}

function checkDependency(packageName, repoPath) {
  const packageJson = readPackageJson(repoPath);
  const dependencies = packageJson.dependencies || {};
  const devDependencies = packageJson.devDependencies || {};

  if (dependencies[packageName] || devDependencies[packageName]) {
    return 'direct';
  }

  if (packageExistsInLock(packageName, repoPath)) {
    return 'indirect';
  }

  return 'unknown';
}

module.exports = {
  checkDependency
};
