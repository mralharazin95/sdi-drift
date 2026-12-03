const { execFile } = require('child_process');
app.get('/ping', (req, res) => {
  const host = '8.8.8.8';
  execFile('ping', ['-c', '1', host], (err, out) => res.send(out));
});
