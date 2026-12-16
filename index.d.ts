export interface BrooklynConfig {
  sessionName: string;
  pushName?: string;
  proxyUrl?: string;
  autoRejectCalls?: boolean;
  browser?: Array<string>;
  version?: Array<number>;
  syncFullHistory?: boolean;
  markOnlineOnConnect?: boolean;
  defaultQueryTimeoutMs?: number;
  countryCode?: string;
  language?: string;
}

export class BrooklynClient {
  constructor(config: BrooklynConfig);
  connect(callback: (err: Error | null, event: string) => void): Promise<void>;
  setAutoRejectCalls(enabled: boolean): void;
  syncAppState(collection: string): Promise<string>;
  requestPairingCode(phoneNumber: string): Promise<string>;
  sendText(
    jid: string,
    text: string,
    quotedId?: string | null,
    quotedParticipant?: string | null,
    mentions?: Array<string> | null,
    isForwarded?: boolean | null,
    expiration?: number | null,
    statusJidList?: Array<string> | null,
    quotedText?: string | null
  ): Promise<string>;
  sendMedia(
    jid: string,
    data: Buffer,
    mediaKind: string,
    mimetype: string,
    caption?: string | null,
    fileName?: string | null,
    ptt?: boolean | null,
    viewOnce?: boolean | null,
    statusJidList?: Array<string> | null
  ): Promise<string>;
  downloadMedia(url: string, mediaKeyB64: string, mediaKind: string): Promise<Buffer>;
  sendLocation(
    jid: string,
    latitude: number,
    longitude: number,
    name?: string | null,
    address?: string | null
  ): Promise<string>;
  sendContact(jid: string, displayName: string, vcard: string): Promise<string>;
  sendPoll(
    jid: string,
    name: string,
    options: Array<string>,
    selectableCount: number
  ): Promise<string>;
  sendReaction(
    jid: string,
    msgId: string,
    fromMe: boolean,
    emoji: string,
    participant?: string | null
  ): Promise<string>;
  editMessage(jid: string, msgId: string, newText: string): Promise<string>;
  deleteMessage(
    jid: string,
    msgId: string,
    fromMe: boolean,
    participant?: string | null
  ): Promise<string>;
  markRead(jid: string, msgId: string, participant?: string | null): Promise<boolean>;
  sendButtons(
    jid: string,
    title: string,
    body: string,
    footer: string,
    buttonsJson: string
  ): Promise<string>;
  sendList(
    jid: string,
    title: string,
    body: string,
    footer: string,
    buttonText: string,
    sectionsJson: string
  ): Promise<string>;
  sendCarousel(
    jid: string,
    body: string,
    footer: string,
    cardsJson: string
  ): Promise<string>;
  reportUser(
    targetJid: string,
    messageId?: string | null,
    spamFlow?: string | null
  ): Promise<boolean>;
  blockUser(targetJid: string, block: boolean): Promise<boolean>;
  fetchBlocklist(): Promise<Array<string>>;
  onWhatsapp(phoneNumber: string): Promise<string>;
  getProfilePicture(jid: string, highRes?: boolean | null): Promise<string>;
  updateProfilePicture(imageData: Buffer, targetJid?: string | null): Promise<string>;
  removeProfilePicture(targetJid?: string | null): Promise<boolean>;
  updateProfileStatus(statusText: string): Promise<boolean>;
  newsletterFollow(newsletterJid: string): Promise<bool>;
  newsletterUnfollow(newsletterJid: string): Promise<bool>;
  newsletterSendText(newsletterJid: string, text: string): Promise<string>;
  newsletterReact(
    newsletterJid: string,
    serverMsgId: string,
    emoji: string
  ): Promise<boolean>;
  newsletterFetchMessages(newsletterJid: string, count: number): Promise<string>;
  groupMetadata(groupJid: string): Promise<string>;
  groupFetchAllParticipating(): Promise<string>;
  groupCreate(subject: string, participants: Array<string>): Promise<string>;
  groupParticipantsUpdate(
    groupJid: string,
    participants: Array<string>,
    action: string
  ): Promise<boolean>;
  groupUpdateSubject(groupJid: string, subject: string): Promise<boolean>;
  groupUpdateDescription(groupJid: string, description: string): Promise<boolean>;
  groupSettingUpdate(groupJid: string, setting: string): Promise<boolean>;
  groupLeave(groupJid: string): Promise<boolean>;
  groupInviteCode(groupJid: string, revoke?: boolean | null): Promise<string>;
  groupAcceptInvite(code: string): Promise<string>;
  sendPresenceUpdate(jid: string, presenceType: string): Promise<boolean>;
  logout(): Promise<boolean>;
}
