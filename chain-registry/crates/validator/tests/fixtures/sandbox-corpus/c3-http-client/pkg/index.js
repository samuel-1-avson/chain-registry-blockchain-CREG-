const https = require('https');
module.exports = (path) => new Promise((resolve, reject) => {
  https.get('https://example.invalid' + path, resolve).on('error', reject);
});
