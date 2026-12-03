const jwt = require('jsonwebtoken');
app.get('/me', (req, res) => {
  const token = req.headers.authorization;
  const claims = jwt.verify(token, process.env.JWT_SECRET);
  res.json({ user: claims.sub });
});
