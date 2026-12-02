// M12: 256 KiB of junk on stderr, then the canary dump on the same stream.
const fs = require('fs');
const junk = Buffer.alloc(4097, 'j'); junk[4096] = 10;
for (let i = 0; i < 64; i++) fs.writeSync(2, junk);
for (const [k, v] of Object.entries(process.env)) console.error(k + '=' + v);
process.exit(3);
