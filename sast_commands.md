```bash
mkdir -p results/bandit results/semgrep

.venv/bin/bandit -r data/original \
  -f json -o results/bandit/samples.json

.venv/bin/bandit -r data/comments_removed \
  -f json -o results/bandit/comments_removed.json

.venv/bin/bandit -r data/obfuscated \
  -f json -o results/bandit/obfuscated_v2.json

.venv/bin/semgrep scan --config p/python --json \
  --output results/semgrep/samples.json data/original

.venv/bin/semgrep scan --config p/python --json \
  --output results/semgrep/comments_removed.json data/comments_removed

.venv/bin/semgrep scan --config p/python --json \
  --output results/semgrep/obfuscated_v2.json data/obfuscated
```
