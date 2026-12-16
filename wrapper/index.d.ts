import { EventEmitter } from 'events';
import { BrooklynClient } from '../index.js';

export type BrowserTuple = [string, string, string];
export type WAVersion = [number, number, number];

export declare const Browsers: {
  ubuntu: (browser?: string) => BrowserTuple;
  macOS: (browser?: string) => BrowserTuple;
  windows: (browser?: string) => BrowserTuple;
  baileys: (browser?: string) => BrowserTuple;
  appropriate: (browser?: string) => BrowserTuple;
};

export declare enum DisconnectReason {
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

export declare function makeWASocket(config?: WASocketConfig): {
  ev: EventEmitter;
  native: BrooklynClient;
  ws: BrooklynClient;
  setAutoRejectCalls: (enabled: boolean) => void;
  syncAppState: (
    collection:
      | 'critical_block'
      | 'critical_unblock_low'
      | 'regular_high'
      | 'regular_low'
      | 'regular'
  ) => Promise<any>;
  requestPairingCode: (phone: string) => Promise<string>;
  sendPresenceUpdate: (type: string, jid: string) => Promise<boolean>;
  readMessages: (
    keys: Array<{ remoteJid: string; id: string; participant?: string }>
  ) => Promise<boolean[]>;
  groupMetadata: (jid: string) => Promise<any>;
  groupFetchAllParticipating: () => Promise<any>;
  groupCreate: (subject: string, participants: string[]) => Promise<any>;
  groupParticipantsUpdate: (
    jid: string,
    participants: string[],
    action: 'add' | 'remove' | 'promote' | 'demote'
  ) => Promise<boolean>;
  groupUpdateSubject: (jid: string, subject: string) => Promise<boolean>;
  groupUpdateDescription: (jid: string, desc: string) => Promise<boolean>;
  groupSettingUpdate: (
    jid: string,
    setting: 'announcement' | 'not_announcement' | 'locked' | 'unlocked'
  ) => Promise<boolean>;
  groupLeave: (jid: string) => Promise<boolean>;
  groupInviteCode: (jid: string) => Promise<string>;
  groupRevokeInvite: (jid: string) => Promise<string>;
  groupAcceptInvite: (code: string) => Promise<string>;
  newsletterFollow: (jid: string) => Promise<boolean>;
  newsletterUnfollow: (jid: string) => Promise<boolean>;
  newsletterSendText: (jid: string, text: string) => Promise<string>;
  newsletterReact: (jid: string, serverId: string, emoji: string) => Promise<boolean>;
  reportUser: (jid: string, messageId?: string, spamFlow?: string) => Promise<boolean>;
  updateBlockStatus: (jid: string, action: 'block' | 'unblock') => Promise<boolean>;
  fetchBlocklist: () => Promise<string[]>;
  profilePictureUrl: (jid: string, type?: 'image' | 'preview') => Promise<string>;
  updateProfilePicture: (jid: string | null, imageBuffer: Buffer) => Promise<string>;
  removeProfilePicture: (jid?: string | null) => Promise<boolean>;
  updateProfileStatus: (status: string) => Promise<boolean>;
  onWhatsApp: (phone: string) => Promise<any>;
  downloadMediaMessage: (msg: { url: string; mediaKey: string; type: string }) => Promise<Buffer>;
  sendMessage: (jid: string, content: any, options?: any) => Promise<any>;
  logout: () => Promise<boolean>;
};

export declare const makeBrooklynSocket: typeof makeWASocket;
export default makeWASocket;
