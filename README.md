# Brooklyn-Rs

Cliente nativo de WhatsApp Multi-Dispositivo escrito en **Rust** con bindings para **Node.js / TypeScript** mediante `NAPI-RS`. Diseñado para ofrecer baja latencia, cifrado Signal completo en memoria y persistencia concurrente en SQLite WAL.

## Características

- **Transporte de baja latencia:** WebSocket sobre TCP optimizado (`TCP_NODELAY`), Noise Protocol (`Noise_XX_25519_AESGCM_SHA256`), soporte para proxy SOCKS5 y reconexión automática.
- **Criptografía Signal nativa:** X3DH, Double Ratchet (`pkmsg` / `msg`), `SenderKey` con firma y verificación matemática XEdDSA sobre Curve25519 y distribución multi-dispositivo (`usync` + `DeviceSentMessage`).
- **Persistencia en SQLite WAL:** Almacenamiento atómico de credenciales, sesiones, PreKeys, SenderKeys, secretos de encuestas y versiones de App State.
- **Mensajería completa:** Texto, citas (`quoted`), menciones, reenvíos, mensajes efímeros, *view once*, imágenes, videos, notas de voz (`ptt` con extracción de duración y *waveform*), documentos, stickers, ubicaciones, contactos (`vCard`), encuestas con descifrado de votos, reacciones, edición, eliminación y estados.
- **Interactivos y Canales:** Botones nativos (`quick_reply`, `cta_url`, `cta_copy`, `cta_call`), listas desplegables (`single_select`), carruseles, gestión completa de grupos, canales (`@newsletter`) y rechazo automático de llamadas.

## Requisitos del sistema

- **Node.js** `>= 18`
- **Rust y Cargo** (`rustup`)
- **Protocol Buffers Compiler (`protoc`)**:
  - Ubuntu / Debian: `sudo apt install -y protobuf-compiler`
  - macOS: `brew install protobuf`
  - Windows: `winget install Google.Protobuf`

## Instalación y compilación

```bash
npm install
npm run build
