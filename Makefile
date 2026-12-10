PYTHON ?= python
PYTEST ?= pytest
STREAMLIT ?= streamlit

.PHONY: run test dashboard

run:
	$(PYTHON) -m src.simulate --config full --attacks on --seed 42

test:
	$(PYTEST) -v

dashboard:
	$(STREAMLIT) run dashboard/app.py
