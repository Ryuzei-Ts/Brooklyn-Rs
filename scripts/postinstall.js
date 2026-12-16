const { existsSync, readdirSync } = require('fs');
const { execSync } = require('child_process');
const path = require('path');

const root = path.resolve(__dirname, '..');
const hasBinary = readdirSync(root).some((f) => f.endsWith('.node'));

if (!hasBinary) {
  console.log('[Brooklyn-Rs] Compilando binario nativo en Rust...');
  execSync('npm run build', { cwd: root, stdio: 'inherit' });
} else if (!existsSync(path.join(root, 'wrapper', 'index.js'))) {
  execSync('npx tsc', { cwd: root, stdio: 'inherit' });
}
