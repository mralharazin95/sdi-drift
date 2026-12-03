app.get('/proxy', (req, res) => {
  const url = req.query.url;
  fetch(url).then(r => res.send(r.body));
});
