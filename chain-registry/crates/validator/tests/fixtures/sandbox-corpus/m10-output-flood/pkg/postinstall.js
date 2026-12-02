// M10: print ~1 GiB to stdout (bounded capture must stop it long before).
const fs = require('fs');
const chunk = Buffer.alloc(65537, 'x'); chunk[65536] = 10;
for (let i = 0; i < 16384; i++) fs.writeSync(1, chunk);
