app.post('/calc', (req, res) => {
  const expr = JSON.parse(req.body.expr);
  res.json({ out: expr });
});
