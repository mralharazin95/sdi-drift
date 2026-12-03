const ALLOWED = ['https://api.example.com'];
app.get('/proxy', (req, res) => {
  const url = ALLOWED[0];
  fetch(url).then(r => res.send(r.body));
});
