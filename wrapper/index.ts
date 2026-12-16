import { EventEmitter } from 'events';
import qrcode from 'qrcode-terminal';
import https from 'https';
import { BrooklynClient } from '../index.js';

export type BrowserTuple = [string, string, string];
export type WAVersion = [number, number, number];

export const FALLBACK_WA_VERSION: WAVersion = [2, 3000, 1059304430];
const WPPCONNECT_VERSIONS_URL = 'https://wppconnect.io/whatsapp-versions/';

export const Browsers = {
  ubuntu: (browser = 'Chrome'): BrowserTuple => ['Ubuntu', browser, '22.04.4'],
  macOS: (browser = 'Desktop'): BrowserTuple => ['Mac OS', browser, '14.4.1'],
  windows: (browser = 'Edge'): BrowserTuple => ['Windows', browser, '10.0.22631'],
  baileys: (browser = 'Chrome'): BrowserTuple => ['Baileys', browser, '6.5.0'],
  appropriate: (browser = 'Chrome'): BrowserTuple => {
    const map: Record<string, string> = {
      darwin: 'Mac OS',
      win32: 'Windows',
      linux: 'Ubuntu',
      android: 'Android',
    };
    return [map[process.platform] || 'Ubuntu', browser, '128.0.0'];
  },
};

export enum DisconnectReason {
  connectionClosed = 428,
  connectionLost = 408,
  connectionReplaced = 440,
  timedOut = 408,
  loggedOut = 401,
  badSession = 500,
  restartRequired = 515,
  multideviceMismatch = 411,
}

export interface WASocketConfig {
  sessionId?: string;
  auth?: string;
  pushName?: string;
  browser?: BrowserTuple;
  version?: WAVersion;
  printQRInTerminal?: boolean;
  pairingNumber?: string;
  markOnlineOnConnect?: boolean;
  syncFullHistory?: boolean;
  autoRejectCalls?: boolean;
  defaultQueryTimeoutMs?: number;
  proxyUrl?: string;
  countryCode?: string;
  language?: string;
}

function parseVersionFromHtml(html: string): WAVersion | null {
  const m = html.match(/(\d+)\.(\d+)\.(\d+)(?:-alpha)?/);
  if (!m) return null;
  const a = Number(m[1]);
  const b = Number(m[2]);
  const c = Number(m[3]);
  if (!Number.isFinite(a) || !Number.isFinite(b) || !Number.isFinite(c)) return null;
  return [a, b, c];
}

function httpGet(url: string, timeoutMs = 5000): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = https.get(
      url,
      { headers: { 'User-Agent': 'brooklyn-rs-version-fetcher' } },
      (res) => {
        if (res.statusCode === 301 || res.statusCode === 302) {
          res.resume();
          return httpGet(res.headers.location!, timeoutMs).then(resolve).catch(reject);
        }
        if (res.statusCode !== 200) {
          res.resume();
          return reject(new Error(`HTTP ${res.statusCode}`));
        }
        let data = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => (data += chunk));
        res.on('end', () => resolve(data));
      }
    );
    req.on('error', reject);
    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error('timeout'));
    });
  });
}

export async function fetchLatestWaVersion(
  fallback: WAVersion = FALLBACK_WA_VERSION
): Promise<WAVersion> {
  try {
    const html = await httpGet(WPPCONNECT_VERSIONS_URL);
    return parseVersionFromHtml(html) ?? fallback;
  } catch {
    return fallback;
  }
}

export function makeWASocket(config: WASocketConfig = {}) {
  const ev = new EventEmitter();
  const sessionName = config.sessionId ?? config.auth ?? 'brooklyn-session';

  const native = new BrooklynClient({
    sessionName,
    pushName: config.pushName,
    proxyUrl: config.proxyUrl,
    autoRejectCalls: config.autoRejectCalls ?? true,
    browser: config.browser ?? Browsers.macOS('Desktop'),
    version: config.version ?? FALLBACK_WA_VERSION,
    syncFullHistory: config.syncFullHistory ?? false,
    markOnlineOnConnect: config.markOnlineOnConnect ?? true,
    defaultQueryTimeoutMs: config.defaultQueryTimeoutMs ?? 15000,
    countryCode: config.countryCode ?? 'MX',
    language: config.language ?? 'es',
  });

  let pairingRequested = false;

  native.connect(async (err: Error | null, rawJson: string) => {
    if (err) {
      ev.emit('connection.update', { connection: 'close', lastDisconnect: err });
      return;
    }

    const parsed = JSON.parse(rawJson);
    const { event, ...data } = parsed;

    if (event === 'connection.update') {
      if (data.qr) {
        if (config.pairingNumber && !pairingRequested) {
          pairingRequested = true;
          try {
            const cleanPhone = config.pairingNumber.replace(/\D/g, '');
            const code = await native.requestPairingCode(cleanPhone);
            ev.emit('connection.update', { ...data, pairingCode: code });
          } catch (e) {
            ev.emit('connection.update', { connection: 'close', lastDisconnect: e });
          }
        } else if (config.printQRInTerminal) {
          qrcode.generate(data.qr, { small: true });
        }
      }

      if (data.connection === 'open' && config.syncFullHistory) {
        native.syncAppState('critical_block').catch(() => {});
        native.syncAppState('regular_high').catch(() => {});
      }
    }

    ev.emit(event, data);
  });

  return {
    ev,
    native,
    ws: native,
    setAutoRejectCalls: (enabled: boolean) => native.setAutoRejectCalls(enabled),
    syncAppState: async (
      collection:
        | 'critical_block'
        | 'critical_unblock_low'
        | 'regular_high'
        | 'regular_low'
        | 'regular'
    ) => JSON.parse(await native.syncAppState(collection)),
    requestPairingCode: (phone: string) =>
      native.requestPairingCode(phone.replace(/\D/g, '')),
    sendPresenceUpdate: (type: string, jid: string) => native.sendPresenceUpdate(jid, type),
    readMessages: (keys: Array<{ remoteJid: string; id: string; participant?: string }>) =>
      Promise.all(keys.map((k) => native.markRead(k.remoteJid, k.id, k.participant ?? null))),
    groupMetadata: async (jid: string) => JSON.parse(await native.groupMetadata(jid)),
    groupFetchAllParticipating: async () =>
      JSON.parse(await native.groupFetchAllParticipating()),
    groupCreate: async (subject: string, participants: string[]) =>
      JSON.parse(await native.groupCreate(subject, participants)),
    groupParticipantsUpdate: (
      jid: string,
      participants: string[],
      action: 'add' | 'remove' | 'promote' | 'demote'
    ) => native.groupParticipantsUpdate(jid, participants, action),
    groupUpdateSubject: (jid: string, subject: string) =>
      native.groupUpdateSubject(jid, subject),
    groupUpdateDescription: (jid: string, desc: string) =>
      native.groupUpdateDescription(jid, desc),
    groupSettingUpdate: (
      jid: string,
      setting: 'announcement' | 'not_announcement' | 'locked' | 'unlocked'
    ) => native.groupSettingUpdate(jid, setting),
    groupLeave: (jid: string) => native.groupLeave(jid),
    groupInviteCode: (jid: string) => native.groupInviteCode(jid, false),
    groupRevokeInvite: (jid: string) => native.groupInviteCode(jid, true),
    groupAcceptInvite: (code: string) => native.groupAcceptInvite(code),
    newsletterFollow: (jid: string) => native.newsletterFollow(jid),
    newsletterUnfollow: (jid: string) => native.newsletterUnfollow(jid),
    newsletterSendText: (jid: string, text: string) => native.newsletterSendText(jid, text),
    newsletterReact: (jid: string, serverId: string, emoji: string) =>
      native.newsletterReact(jid, serverId, emoji),
    reportUser: (jid: string, messageId?: string, spamFlow?: string) =>
      native.reportUser(jid, messageId ?? null, spamFlow ?? null),
    updateBlockStatus: (jid: string, action: 'block' | 'unblock') =>
      native.blockUser(jid, action === 'block'),
    fetchBlocklist: () => native.fetchBlocklist(),
    profilePictureUrl: (jid: string, type: 'image' | 'preview' = 'image') =>
      native.getProfilePicture(jid, type === 'image'),
    updateProfilePicture: (jid: string | null, imageBuffer: Buffer) =>
      native.updateProfilePicture(imageBuffer, jid),
    removeProfilePicture: (jid?: string | null) =>
      native.removeProfilePicture(jid ?? null),
    updateProfileStatus: (status: string) => native.updateProfileStatus(status),
    onWhatsApp: async (phone: string) => JSON.parse(await native.onWhatsapp(phone)),
    downloadMediaMessage: (msg: { url: string; mediaKey: string; type: string }) =>
      native.downloadMedia(msg.url, msg.mediaKey, msg.type),
    sendMessage: async (jid: string, content: any, options: any = {}) => {
      if (content.text !== undefined) {
        if (jid.endsWith('@newsletter')) {
          return native.newsletterSendText(jid, content.text);
        }
        return native.sendText(
          jid,
          content.text,
          options.quoted?.key?.id ?? null,
          options.quoted?.key?.participant ?? null,
          content.mentions ?? null,
          content.forward ?? false,
          options.ephemeralExpiration ?? null,
          options.statusJidList ?? null,
          options.quoted?.text ?? options.quoted?.message?.conversation ?? null
        );
      }
      if (content.image) {
        return native.sendMedia(
          jid,
          content.image,
          'image',
          content.mimetype ?? 'image/jpeg',
          content.caption ?? null,
          null,
          false,
          content.viewOnce ?? false,
          options.statusJidList ?? null
        );
      }
      if (content.video) {
        return native.sendMedia(
          jid,
          content.video,
          'video',
          content.mimetype ?? 'video/mp4',
          content.caption ?? null,
          null,
          false,
          content.viewOnce ?? false,
          options.statusJidList ?? null
        );
      }
      if (content.audio) {
        return native.sendMedia(
          jid,
          content.audio,
          'audio',
          content.mimetype ?? 'audio/ogg; codecs=opus',
          null,
          null,
          content.ptt ?? true,
          false,
          options.statusJidList ?? null
        );
      }
      if (content.document) {
        return native.sendMedia(
          jid,
          content.document,
          'document',
          content.mimetype ?? 'application/octet-stream',
          null,
          content.fileName ?? 'documento',
          false,
          false,
          null
        );
      }
      if (content.sticker) {
        return native.sendMedia(
          jid,
          content.sticker,
          'sticker',
          content.mimetype ?? 'image/webp',
          null,
          null,
          false,
          false,
          null
        );
      }
      if (content.location) {
        return native.sendLocation(
          jid,
          content.location.degreesLatitude,
          content.location.degreesLongitude,
          content.location.name ?? null,
          content.location.address ?? null
        );
      }
      if (content.contacts) {
        const c = content.contacts.contacts[0];
        return native.sendContact(jid, c.displayName, c.vcard);
      }
      if (content.poll) {
        return native.sendPoll(
          jid,
          content.poll.name,
          content.poll.values,
          content.poll.selectableCount ?? 1
        );
      }
      if (content.react) {
        return native.sendReaction(
          jid,
          content.react.key.id,
          content.react.key.fromMe ?? false,
          content.react.text,
          content.react.key.participant ?? null
        );
      }
      if (content.edit) {
        return native.editMessage(jid, content.edit.id, content.text ?? '');
      }
      if (content.delete) {
        return native.deleteMessage(
          jid,
          content.delete.id,
          content.delete.fromMe ?? true,
          content.delete.participant ?? null
        );
      }
      if (content.buttons) {
        return native.sendButtons(
          jid,
          content.title ?? '',
          content.body ?? '',
          content.footer ?? '',
          JSON.stringify(content.buttons)
        );
      }
      if (content.sections) {
        return native.sendList(
          jid,
          content.title ?? '',
          content.text ?? content.body ?? '',
          content.footer ?? '',
          content.buttonText ?? 'Ver opciones',
          JSON.stringify(content.sections)
        );
      }
      if (content.cards) {
        return native.sendCarousel(
          jid,
          content.body ?? '',
          content.footer ?? '',
          JSON.stringify(content.cards)
        );
      }
      throw new Error('Tipo de contenido no soportado');
    },
    logout: () => native.logout(),
  };
}

export const makeBrooklynSocket = makeWASocket;
export default makeWASocket;
