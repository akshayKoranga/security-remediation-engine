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

  console.log(`Updating ${packageName} to ${version}`);

  execSync(`npm install ${packageName}@${version}`, {
    cwd: repoPath,
    stdio: 'inherit'
  });
}

module.exports = {
  fix
};
