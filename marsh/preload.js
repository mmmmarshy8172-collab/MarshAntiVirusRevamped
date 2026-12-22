'use strict';
const { contextBridge, ipcRenderer } = require('electron');

// Renderer access is restricted to the channels used by the local UI.
const INVOKE_CHANNELS = new Set([
  'stats', 'log', 'settings:get', 'settings:set', 'app:admin', 'native-service:status', 'security:posture',
  'drivers:audit',
  'shield:get', 'shield:set', 'realtime:status', 'ransom:status', 'quar:status', 'quar:list', 'quar:add', 'quar:restore', 'quar:delete',
  'dlg:confirm', 'dlg:target', 'dlg:files', 'scan:cancel', 'scan:start',
  'tools:junk', 'tools:shred', 'tools:startup', 'tools:startupSet', 'tools:pwned', 'defender:status',
  'defs:signed', 'fw:status', 'fw:logging', 'fw:mode', 'fw:list', 'fw:block', 'fw:pick', 'fw:unblock',
  'defender:update', 'defender:scan', 'defender:history', 'defender:enable-protection', 'processes:scan',
  'attachments:scan', 'vpn:list', 'vpn:connect', 'vpn:disconnect', 'vpn:settings', 'privacy:audit', 'privacy:open',
  'clip:copy'
]);
const EVENT_CHANNELS = new Set(['event', 'scan:progress']);

contextBridge.exposeInMainWorld('marsh', Object.freeze({
  invoke: (channel, ...args) => {
    if (!INVOKE_CHANNELS.has(channel)) return Promise.resolve({ ok: false, error: 'Unsupported application action.' });
    return ipcRenderer.invoke(channel, ...args);
  },
  on: (channel, callback) => {
    if (!EVENT_CHANNELS.has(channel) || typeof callback !== 'function') return () => {};
    const handler = (_event, data) => callback(data);
    ipcRenderer.on(channel, handler);
    return () => ipcRenderer.removeListener(channel, handler);
  }
}));
