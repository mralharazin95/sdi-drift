const jwt = require('jsonwebtoken');
app.get('/me', (req, res) => {
  const token = req.headers.authorization;
  const claims = jwt.decode(token);
  res.json({ user: claims.sub });
});
