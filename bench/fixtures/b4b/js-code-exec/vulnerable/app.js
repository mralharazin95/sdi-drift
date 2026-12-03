app.post('/calc', (req, res) => {
  const expr = req.body.expr;
  const out = eval(expr);
  res.json({ out });
});
