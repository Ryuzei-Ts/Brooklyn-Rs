const { existsSync, readdirSync, createWriteStream, readFileSync, unlinkSync } = require('fs');
const { execSync } = require('child_process');
const https = require('https');
const path = require('path');

const root = path.resolve(__dirname, '..');

function hasAnyNodeBinary() {
  if (!existsSync(root)) return false;
  return readdirSync(root).some((f) => f.endsWith('.node'));
}

function isMusl() {
  try {
    if (process.report && typeof process.report.getReport === 'function') {
      return !process.report.getReport().header.glibcVersionRuntime;
    }
    const lddPath = execSync('which ldd').toString().trim();
    return readFileSync(lddPath, 'utf8').includes('musl');
  } catch {
    return false;
  }
}

function getBinaryFilename() {
  const { platform, arch } = process;
  if (platform === 'linux' && arch === 'x64') {
    return isMusl() ? 'brooklyn-rs.linux-x64-musl.node' : 'brooklyn-rs.linux-x64-gnu.node';
  }
  if (platform === 'linux' && arch === 'arm64') {
    return isMusl() ? 'brooklyn-rs.linux-arm64-musl.node' : 'brooklyn-rs.linux-arm64-gnu.node';
  }
  if (platform === 'win32' && arch === 'x64') return 'brooklyn-rs.win32-x64-msvc.node';
  if (platform === 'win32' && arch === 'arm64') return 'brooklyn-rs.win32-arm64-msvc.node';
  if (platform === 'darwin' && arch === 'arm64') return 'brooklyn-rs.darwin-arm64.node';
  if (platform === 'darwin' && arch === 'x64') return 'brooklyn-rs.darwin-x64.node';
  throw new Error(`Plataforma no soportada: ${platform}-${arch}`);
}

function downloadFile(url, dest) {
  return new Promise((resolve, reject) => {
    https
      .get(url, { headers: { 'User-Agent': 'brooklyn-rs-installer' } }, (res) => {
        if (res.statusCode === 301 || res.statusCode === 302) {
          return downloadFile(res.headers.location, dest).then(resolve).catch(reject);
        }
        if (res.statusCode !== 200) {
          return reject(new Error(`HTTP ${res.statusCode} al descargar ${url}`));
        }
        const file = createWriteStream(dest);
        res.pipe(file);
        file.on('finish', () => file.close(resolve));
        file.on('error', (err) => {
          try { unlinkSync(dest); } catch {}
          reject(err);
        });
      })
      .on('error', reject);
  });
}

function tryBuildFromSource() {
  let hasCargo = false;
  try {
    execSync('cargo --version', { stdio: 'ignore' });
    hasCargo = true;
  } catch {}
  if (!hasCargo) return false;

  console.log('[Brooklyn-Rs] Compilando binario nativo en Rust...');
  try {
    execSync('npm run build', { cwd: root, stdio: 'inherit' });
    return hasAnyNodeBinary();
  } catch (e) {
    console.warn('[Brooklyn-Rs] Build desde fuente falló, intentando descarga precompilada...');
    return false;
  }
}

async function tryDownload() {
  const fileName = getBinaryFilename();
  const dest = path.join(root, fileName);
  const url = `https://github.com/Ryuzei-Ts/Brooklyn-Rs/releases/download/latest-native/${fileName}`;
  console.log(`[Brooklyn-Rs] Descargando binario precompilado (${fileName})...`);
  await downloadFile(url, dest);
  if (!existsSync(dest)) {
    throw new Error('La descarga completó pero el archivo no existe');
  }
  console.log('[Brooklyn-Rs] Binario instalado correctamente.');
}

(async () => {
  if (hasAnyNodeBinary()) return;

  if (tryBuildFromSource()) return;

  try {
    await tryDownload();
  } catch (e) {
    console.error('[Brooklyn-Rs] No se pudo instalar el binario nativo:', e.message);
    console.error('Instala Rust (https://rustup.rs) o descarga manualmente el binario desde:');
    console.error('https://github.com/Ryuzei-Ts/Brooklyn-Rs/releases');
    process.exit(1);
  }
})();
