app.get('/q', (req, res) => {
  const q = req.query.q;
  document.getElementById('out').innerHTML = q;
});
