const { execSync } = require('child_process');

function validate(repoPath) {
  console.log('Running Angular build validation');

  execSync('npm run build', {
    cwd: repoPath,
    stdio: 'inherit'
  });
}

module.exports = {
  validate
};
