import { EventEmitter } from 'events';
import { BrooklynClient } from '../index.js';

export interface BrooklynOptions {
  sessionId: string;
  proxyUrl?: string;
  autoRejectCalls?: boolean;
}

export function makeBrooklynSocket(options: BrooklynOptions) {
  const ev = new EventEmitter();
  const native = new BrooklynClient(
    options.sessionId,
    options.proxyUrl ?? null,
    options.autoRejectCalls ?? true
  );

  native.connect((err: Error | null, rawJson: string) => {
    if (err) {
      ev.emit('connection.update', { connection: 'close', lastDisconnect: err });
      return;
    }
    const parsed = JSON.parse(rawJson);
    const { event, ...data } = parsed;
    ev.emit(event, data);
  });

  return {
    ev,
    native,
    setAutoRejectCalls: (enabled: boolean) => native.setAutoRejectCalls(enabled),
    syncAppState: async (
      collection:
        | 'critical_block'
        | 'critical_unblock_low'
        | 'regular_high'
        | 'regular_low'
        | 'regular'
    ) => JSON.parse(await native.syncAppState(collection)),
    requestPairingCode: (phone: string) => native.requestPairingCode(phone),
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
    onWhatsApp: async (phone: string) => JSON.parse(await native.onWhatsApp(phone)),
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
