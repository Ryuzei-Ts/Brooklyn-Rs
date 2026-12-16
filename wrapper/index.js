"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.makeBrooklynSocket = exports.DisconnectReason = exports.Browsers = void 0;
exports.makeWASocket = makeWASocket;

const events_1 = require("events");
const qrcode_terminal_1 = __importDefault(require("qrcode-terminal"));
const index_js_1 = require("../index.js");

exports.Browsers = {
    ubuntu: (browser = 'Chrome') => ['Ubuntu', browser, '22.04.4'],
    macOS: (browser = 'Desktop') => ['Mac OS', browser, '14.4.1'],
    windows: (browser = 'Edge') => ['Windows', browser, '10.0.22631'],
    baileys: (browser = 'Chrome') => ['Baileys', browser, '6.5.0'],
    appropriate: (browser = 'Chrome') => {
        const map = {
            darwin: 'Mac OS',
            win32: 'Windows',
            linux: 'Ubuntu',
            android: 'Android',
        };
        return [map[process.platform] || 'Ubuntu', browser, '128.0.0'];
    },
};

var DisconnectReason;
(function (DisconnectReason) {
    DisconnectReason[DisconnectReason["connectionClosed"] = 428] = "connectionClosed";
    DisconnectReason[DisconnectReason["connectionLost"] = 408] = "connectionLost";
    DisconnectReason[DisconnectReason["connectionReplaced"] = 440] = "connectionReplaced";
    DisconnectReason[DisconnectReason["timedOut"] = 408] = "timedOut";
    DisconnectReason[DisconnectReason["loggedOut"] = 401] = "loggedOut";
    DisconnectReason[DisconnectReason["badSession"] = 500] = "badSession";
    DisconnectReason[DisconnectReason["restartRequired"] = 515] = "restartRequired";
    DisconnectReason[DisconnectReason["multideviceMismatch"] = 411] = "multideviceMismatch";
})(DisconnectReason || (exports.DisconnectReason = DisconnectReason = {}));

function makeWASocket(config = {}) {
    const ev = new events_1.EventEmitter();
    const sessionName = config.sessionId ?? config.auth ?? 'brooklyn-session';

    const native = new index_js_1.BrooklynClient({
        sessionName,
        pushName: config.pushName,
        proxyUrl: config.proxyUrl,
        autoRejectCalls: config.autoRejectCalls ?? true,
        browser: config.browser ?? exports.Browsers.macOS('Desktop'),
        version: config.version ?? [2, 3000, 1015901307],
        syncFullHistory: config.syncFullHistory ?? false,
        markOnlineOnConnect: config.markOnlineOnConnect ?? true,
        defaultQueryTimeoutMs: config.defaultQueryTimeoutMs ?? 15000,
        countryCode: config.countryCode ?? 'MX',
        language: config.language ?? 'es',
    });

    let pairingRequested = false;

    native.connect(async (err, rawJson) => {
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
                    }
                    catch (e) {
                        ev.emit('connection.update', { connection: 'close', lastDisconnect: e });
                    }
                }
                else if (config.printQRInTerminal) {
                    qrcode_terminal_1.default.generate(data.qr, { small: true });
                }
            }

            if (data.connection === 'open' && config.syncFullHistory) {
                native.syncAppState('critical_block').catch(() => { });
                native.syncAppState('regular_high').catch(() => { });
            }
        }

        ev.emit(event, data);
    });

    return {
        ev,
        native,
        ws: native,
        setAutoRejectCalls: (enabled) => native.setAutoRejectCalls(enabled),
        syncAppState: async (collection) => JSON.parse(await native.syncAppState(collection)),
        requestPairingCode: (phone) => native.requestPairingCode(phone.replace(/\D/g, '')),
        sendPresenceUpdate: (type, jid) => native.sendPresenceUpdate(jid, type),
        readMessages: (keys) => Promise.all(keys.map((k) => native.markRead(k.remoteJid, k.id, k.participant ?? null))),
        groupMetadata: async (jid) => JSON.parse(await native.groupMetadata(jid)),
        groupFetchAllParticipating: async () => JSON.parse(await native.groupFetchAllParticipating()),
        groupCreate: async (subject, participants) => JSON.parse(await native.groupCreate(subject, participants)),
        groupParticipantsUpdate: (jid, participants, action) => native.groupParticipantsUpdate(jid, participants, action),
        groupUpdateSubject: (jid, subject) => native.groupUpdateSubject(jid, subject),
        groupUpdateDescription: (jid, desc) => native.groupUpdateDescription(jid, desc),
        groupSettingUpdate: (jid, setting) => native.groupSettingUpdate(jid, setting),
        groupLeave: (jid) => native.groupLeave(jid),
        groupInviteCode: (jid) => native.groupInviteCode(jid, false),
        groupRevokeInvite: (jid) => native.groupInviteCode(jid, true),
        groupAcceptInvite: (code) => native.groupAcceptInvite(code),
        newsletterFollow: (jid) => native.newsletterFollow(jid),
        newsletterUnfollow: (jid) => native.newsletterUnfollow(jid),
        newsletterSendText: (jid, text) => native.newsletterSendText(jid, text),
        newsletterReact: (jid, serverId, emoji) => native.newsletterReact(jid, serverId, emoji),
        reportUser: (jid, messageId, spamFlow) => native.reportUser(jid, messageId ?? null, spamFlow ?? null),
        updateBlockStatus: (jid, action) => native.blockUser(jid, action === 'block'),
        fetchBlocklist: () => native.fetchBlocklist(),
        profilePictureUrl: (jid, type = 'image') => native.getProfilePicture(jid, type === 'image'),
        updateProfilePicture: (jid, imageBuffer) => native.updateProfilePicture(imageBuffer, jid),
        removeProfilePicture: (jid) => native.removeProfilePicture(jid ?? null),
        updateProfileStatus: (status) => native.updateProfileStatus(status),
        onWhatsApp: async (phone) => JSON.parse(await native.onWhatsapp(phone)),
        downloadMediaMessage: (msg) => native.downloadMedia(msg.url, msg.mediaKey, msg.type),
        sendMessage: async (jid, content, options = {}) => {
            if (content.text !== undefined) {
                if (jid.endsWith('@newsletter')) {
                    return native.newsletterSendText(jid, content.text);
                }
                return native.sendText(jid, content.text, options.quoted?.key?.id ?? null, options.quoted?.key?.participant ?? null, content.mentions ?? null, content.forward ?? false, options.ephemeralExpiration ?? null, options.statusJidList ?? null, options.quoted?.text ?? options.quoted?.message?.conversation ?? null);
            }
            if (content.image) {
                return native.sendMedia(jid, content.image, 'image', content.mimetype ?? 'image/jpeg', content.caption ?? null, null, false, content.viewOnce ?? false, options.statusJidList ?? null);
            }
            if (content.video) {
                return native.sendMedia(jid, content.video, 'video', content.mimetype ?? 'video/mp4', content.caption ?? null, null, false, content.viewOnce ?? false, options.statusJidList ?? null);
            }
            if (content.audio) {
                return native.sendMedia(jid, content.audio, 'audio', content.mimetype ?? 'audio/ogg; codecs=opus', null, null, content.ptt ?? true, false, options.statusJidList ?? null);
            }
            if (content.document) {
                return native.sendMedia(jid, content.document, 'document', content.mimetype ?? 'application/octet-stream', null, content.fileName ?? 'documento', false, false, null);
            }
            if (content.sticker) {
                return native.sendMedia(jid, content.sticker, 'sticker', content.mimetype ?? 'image/webp', null, null, false, false, null);
            }
            if (content.location) {
                return native.sendLocation(jid, content.location.degreesLatitude, content.location.degreesLongitude, content.location.name ?? null, content.location.address ?? null);
            }
            if (content.contacts) {
                const c = content.contacts.contacts[0];
                return native.sendContact(jid, c.displayName, c.vcard);
            }
            if (content.poll) {
                return native.sendPoll(jid, content.poll.name, content.poll.values, content.poll.selectableCount ?? 1);
            }
            if (content.react) {
                return native.sendReaction(jid, content.react.key.id, content.react.key.fromMe ?? false, content.react.text, content.react.key.participant ?? null);
            }
            if (content.edit) {
                return native.editMessage(jid, content.edit.id, content.text ?? '');
            }
            if (content.delete) {
                return native.deleteMessage(jid, content.delete.id, content.delete.fromMe ?? true, content.delete.participant ?? null);
            }
            if (content.buttons) {
                return native.sendButtons(jid, content.title ?? '', content.body ?? '', content.footer ?? '', JSON.stringify(content.buttons));
            }
            if (content.sections) {
                return native.sendList(jid, content.title ?? '', content.text ?? content.body ?? '', content.footer ?? '', content.buttonText ?? 'Ver opciones', JSON.stringify(content.sections));
            }
            if (content.cards) {
                return native.sendCarousel(jid, content.body ?? '', content.footer ?? '', JSON.stringify(content.cards));
            }
            throw new Error('Tipo de contenido no soportado');
        },
        logout: () => native.logout(),
    };
}

exports.makeBrooklynSocket = makeWASocket;
exports.default = makeWASocket;
