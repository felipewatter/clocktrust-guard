# Contributing

Use a branch and pull request, Python 3.11+, synthetic fixtures only, deterministic tests and no runtime dependency without justification. Install with `python -m pip install .`, run `python -m unittest discover -s tests -v` and `python -m compileall -q src tests scripts`. For changes to policy semantics update rules, schema, threat model and tests. Avoid unsafe runtime network access or clock changes. Disclose vulnerabilities privately per SECURITY.md. Do not commit generated reports, personal data, environment files or secrets. License: MIT.
