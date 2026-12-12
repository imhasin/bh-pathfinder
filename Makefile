# bh-pathfinder dev targets. `make benchmark` reproduces the README scale numbers.
PYTHON ?= python3
COV_MIN ?= 84

.PHONY: install test test-adversarial coverage golden test-neo4j benchmark benchmark-quick

install:
	$(PYTHON) -m pip install -e '.[dev]'

test:
	$(PYTHON) -m pytest -q

test-adversarial:
	$(PYTHON) -m pytest -q -m adversarial

coverage:
	$(PYTHON) -m pytest -q --cov --cov-report=term --cov-fail-under=$(COV_MIN)

golden:
	UPDATE_GOLDEN=1 $(PYTHON) -m pytest -q tests/test_golden.py

# Needs a THROWAWAY neo4j (the tests wipe it), e.g.
#   docker run -d -p127.0.0.1:7687:7687 -e NEO4J_AUTH=neo4j/bloodhoundpass neo4j:5-community
test-neo4j:
	BH_NEO4J_URI=bolt://127.0.0.1:7687 BH_NEO4J_ALLOW_WIPE=1 $(PYTHON) -m pytest -q tests/test_live_neo4j.py

benchmark:
	$(PYTHON) bench/scale/run_scale.py --sizes 1000,5000,20000,50000 --seeds 7,11,23

benchmark-quick:
	$(PYTHON) bench/scale/run_scale.py --sizes 1000,5000 --seeds 7 --out /tmp/bh-pathfinder-bench
