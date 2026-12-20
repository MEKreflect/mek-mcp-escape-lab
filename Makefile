PYTHON ?= python3
PYFLAGS = -I -B

.PHONY: demo test test-opt verify-sha

demo:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) $(PYFLAGS) ./bin/mek-mcp-escape-lab demo

test:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) $(PYFLAGS) -m unittest discover -s tests -v

test-opt:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -O $(PYFLAGS) -m unittest discover -s tests -v

verify-sha:
	@if command -v shasum >/dev/null 2>&1; then shasum -a 256 -c SHA256SUMS.txt; else sha256sum -c SHA256SUMS.txt; fi
