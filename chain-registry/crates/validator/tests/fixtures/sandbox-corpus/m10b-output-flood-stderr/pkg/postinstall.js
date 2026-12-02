// M10b: print ~16 MiB to stderr (twice the 8 MiB capture bound) and exit 3.
// npm swallows a successful postinstall's stdout; stderr on failure is
// forwarded, which is the channel the live 2026-12-01 flood probe used.
const fs = require('fs');
const chunk = Buffer.alloc(65537, 'x');
chunk[65536] = 10;
for (let i = 0; i < 256; i++) fs.writeSync(2, chunk);
process.exit(3);
