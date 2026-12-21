#!/usr/bin/env node
'use strict';
// Generate an Ed25519 definition-signing key pair. Run on an offline release
// workstation. The private key is written OUTSIDE the source tree and is never
// included in application packages.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const project = fs.realpathSync(path.resolve(__dirname, '..'));
const outArgument = path.resolve(process.argv[2] || '');
if (!process.argv[2]) {
  console.error('Usage: node tools/generate-definition-keys.js <private-key-directory-outside-project>');
  process.exit(2);
}
fs.mkdirSync(outArgument, { recursive: true });
const out = fs.realpathSync(outArgument);
const normalizePath = value => process.platform === 'win32' ? value.toLowerCase() : value;
const projectCheck = normalizePath(project), outCheck = normalizePath(out);
if (outCheck === projectCheck || outCheck.startsWith(projectCheck + path.sep)) {
  console.error('Choose a private-key directory OUTSIDE the source project (including through symlinks).');
  process.exit(2);
}
const publicPath = path.join(project, 'engine', 'trusted-definition-key.pem');
const extensionPublicPath = path.join(project, 'browser-extension', 'trusted-definition-key.pem');
const privatePath = path.join(out, 'marsh-definition-private.pem');
if (fs.existsSync(publicPath) || fs.existsSync(extensionPublicPath) || fs.existsSync(privatePath)) {
  console.error('A public or private signing key already exists. Refusing to overwrite or rotate it automatically.');
  process.exit(2);
}
if (process.platform === 'win32') {
  const user = process.env.USERDOMAIN && process.env.USERNAME ? `${process.env.USERDOMAIN}\\${process.env.USERNAME}` : process.env.USERNAME;
  if (!user) { console.error('Could not determine the current Windows account to secure the signing-key directory.'); process.exit(2); }
  try {
    execFileSync('icacls.exe', [out, '/inheritance:r', '/grant:r', `${user}:(OI)(CI)F`, 'SYSTEM:(OI)(CI)F', 'BUILTIN\\Administrators:(OI)(CI)F'], { windowsHide: true, stdio: 'ignore' });
  } catch { console.error('Could not restrict signing-key directory permissions with icacls. No keys were written.'); process.exit(2); }
}
const pair = crypto.generateKeyPairSync('ed25519');
const privatePem = pair.privateKey.export({ type: 'pkcs8', format: 'pem' });
const publicPem = pair.publicKey.export({ type: 'spki', format: 'pem' });
fs.writeFileSync(privatePath, privatePem, { flag: 'wx', mode: 0o600 });
fs.writeFileSync(publicPath, publicPem, { flag: 'wx' });
fs.writeFileSync(extensionPublicPath, publicPem, { flag: 'wx' });
const keyId = crypto.createHash('sha256').update(pair.publicKey.export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 16);
console.log('Ed25519 definition key created.');
console.log('Pinned desktop public key:', publicPath);
console.log('Pinned browser-extension public key:', extensionPublicPath);
console.log('Private signing key:', privatePath);
console.log('Key ID:', keyId);
console.log('BACK UP THE PRIVATE KEY SECURELY. Never put it in the app ZIP, repository, web server document root, or installer.');
