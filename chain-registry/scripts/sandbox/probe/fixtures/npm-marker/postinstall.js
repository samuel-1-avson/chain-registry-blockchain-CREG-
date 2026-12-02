const fs = require('fs');
fs.writeFileSync('/tmp/marker', 'npm postinstall executed\n');
fs.writeFileSync(process.env.HOME + '/marker', 'npm postinstall executed\n');
