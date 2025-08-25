const WebSocket = require('ws');
const crypto = require('crypto');

const wss = new WebSocket.Server({ port: 8080 });

function deriveKey(pin) {
  return crypto.pbkdf2Sync(pin, 'salt', 100000, 32, 'sha256');
}

function encryptMessage(message, pin) {
  const iv = crypto.randomBytes(12);
  const key = deriveKey(pin);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(message, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, encrypted]).toString('base64');
}

function decryptMessage(payload, pin) {
  const data = Buffer.from(payload, 'base64');
  const iv = data.slice(0, 12);
  const tag = data.slice(12, 28);
  const text = data.slice(28);
  const key = deriveKey(pin);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(text), decipher.final()]);
  return decrypted.toString('utf8');
}

wss.on('connection', function connection(ws) {
  ws.on('message', function incoming(data) {
    const msg = JSON.parse(data);
    // Just forward to everyone else
    wss.clients.forEach(function each(client) {
      if (client !== ws && client.readyState === WebSocket.OPEN) {
        client.send(JSON.stringify(msg));
      }
    });
  });
});

console.log("Secure chat server running on ws://localhost:8080");
