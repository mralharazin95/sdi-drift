app.get('/q', (req, res) => {
  const q = req.query.q;
  document.getElementById('out').textContent = q;
});
