const { existsSync, readFileSync } = require('fs');
const { join } = require('path');

const { platform, arch } = process;

let nativeBinding = null;
let loadError = null;

function isMusl() {
  if (!process.report || typeof process.report.getReport !== 'function') {
    try {
      const lddPath = require('child_process').execSync('which ldd').toString().trim();
      return readFileSync(lddPath, 'utf8').includes('musl');
    } catch {
      return false;
    }
  } else {
    const { glibcVersionRuntime } = process.report.getReport().header;
    return !glibcVersionRuntime;
  }
}

function getPlatformFile() {
  switch (platform) {
    case 'android':
      if (arch === 'arm64') return 'brooklyn-rs.android-arm64.node';
      if (arch === 'arm') return 'brooklyn-rs.android-arm-eabi.node';
      break;
    case 'win32':
      if (arch === 'x64') return 'brooklyn-rs.win32-x64-msvc.node';
      if (arch === 'arm64') return 'brooklyn-rs.win32-arm64-msvc.node';
      break;
    case 'darwin':
      if (arch === 'x64') return 'brooklyn-rs.darwin-x64.node';
      if (arch === 'arm64') return 'brooklyn-rs.darwin-arm64.node';
      break;
    case 'linux':
      if (arch === 'x64') {
        if (isMusl() && existsSync(join(__dirname, 'brooklyn-rs.linux-x64-musl.node'))) {
          return 'brooklyn-rs.linux-x64-musl.node';
        }
        return 'brooklyn-rs.linux-x64-gnu.node';
      }
      if (arch === 'arm64') {
        if (isMusl() && existsSync(join(__dirname, 'brooklyn-rs.linux-arm64-musl.node'))) {
          return 'brooklyn-rs.linux-arm64-musl.node';
        }
        return 'brooklyn-rs.linux-arm64-gnu.node';
      }
      break;
  }
  throw new Error(`Arquitectura no soportada: ${platform}-${arch}`);
}

const directNode = join(__dirname, 'brooklyn-rs.node');
if (existsSync(directNode)) {
  try {
    nativeBinding = require(directNode);
  } catch (e) {
    loadError = e;
  }
}

if (!nativeBinding) {
  const localFile = join(__dirname, getPlatformFile());
  try {
    if (existsSync(localFile)) {
      nativeBinding = require(localFile);
    } else {
      nativeBinding = require(
        `@brooklyn-rs/${getPlatformFile().replace('brooklyn-rs.', '').replace('.node', '')}`
      );
    }
  } catch (e) {
    loadError = e;
  }
}

if (!nativeBinding) {
  if (loadError) {
    throw loadError;
  }
  throw new Error('No se pudo cargar el binario nativo brooklyn-rs');
}

module.exports.BrooklynClient = nativeBinding.BrooklynClient;
