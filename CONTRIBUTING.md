# Contributing

Bug reports with a small SARIF file that shows the problem are the most useful contribution.

```bash
python -m unittest discover -s tests -v          # the whole suite, standard library only
SDI_REAL_SEMGREP=1 python -m unittest tests.test_sarif_html.LiveSemgrep   # needs semgrep installed
```

Rules of thumb: keep the core dependency-free, add a test for every gate or parsing rule, and never add wording that promises a result the tool cannot prove (see SECURITY.md).
