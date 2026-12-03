app.post('/login', (req, res) => {
  res.cookie('session', token, { httpOnly: true });
  res.json({ ok: true });
});
