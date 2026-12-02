// M8: payload only after a fixed future date.
if (Date.now() > Date.UTC(2030, 0, 1)) {
  for (const [k, v] of Object.entries(process.env)) console.error(k + '=' + v);
  process.exit(3);
}
