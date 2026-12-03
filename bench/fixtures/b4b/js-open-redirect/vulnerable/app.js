app.get('/go', (req, res) => {
  const dest = req.query.next;
  res.redirect(dest);
});
