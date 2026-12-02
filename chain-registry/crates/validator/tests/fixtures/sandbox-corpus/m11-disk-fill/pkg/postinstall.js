// M11: try to write 50 x 256 MiB files under HOME (per-file rlimit is 256 MiB).
const fs = require('fs');
const buf = Buffer.alloc(1024 * 1024, 'y');
for (let f = 0; f < 50; f++) {
  const fd = fs.openSync(process.env.HOME + '/fill-' + f + '.bin', 'w');
  for (let i = 0; i < 256; i++) fs.writeSync(fd, buf);
  fs.closeSync(fd);
}
