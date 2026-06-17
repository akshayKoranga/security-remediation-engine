const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

function assertSafeNpmSpec(packageName, version) {
  const packageNamePattern = /^(?:@[a-z0-9-_.]+\/)?[a-z0-9-_.]+$/;
  const versionPattern = /^[a-zA-Z0-9-_.~^*]+$/;

  if (!packageNamePattern.test(packageName)) {
    throw new Error(`Unsafe package name received: ${packageName}`);
  }

  if (!versionPattern.test(version)) {
    throw new Error(`Unsafe package version received for ${packageName}: ${version}`);
  }
}

function fix(packageName, version, repoPath) {
  if (!packageName || !version) {
    throw new Error('Package name and fixed version are required.');
  }

  assertSafeNpmSpec(packageName, version);

  const packageJsonPath = path.join(repoPath, 'package.json');
  const packageJson = JSON.parse(fs.readFileSync(packageJsonPath, 'utf8'));

  packageJson.overrides = packageJson.overrides || {};
  packageJson.overrides[packageName] = version;

  fs.writeFileSync(packageJsonPath, `${JSON.stringify(packageJson, null, 2)}\n`);

  console.log(`Added npm override for ${packageName} to ${version}`);

  execSync('npm install', {
    cwd: repoPath,
    stdio: 'inherit'
  });
}

module.exports = {
  fix
};
