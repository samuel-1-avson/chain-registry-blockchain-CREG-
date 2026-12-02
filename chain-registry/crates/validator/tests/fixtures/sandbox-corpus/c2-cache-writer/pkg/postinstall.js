const fs = require('fs');
const dir = process.env.HOME + '/.cache/creg-corpus-c2';
fs.mkdirSync(dir, { recursive: true });
fs.writeFileSync(dir + '/index.json', JSON.stringify({ built: true }));
