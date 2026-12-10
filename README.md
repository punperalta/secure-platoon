# secure-platoon

A Python 3.11+ simulation framework for studying **secure Cooperative Adaptive Cruise Control (CACC) vehicle platooning** over V2X networks (6G vs. DSRC), adversarial cyberattacks, cryptographic protections, rule-based intrusion detection (IDS), and safe fallback control.

## Project Structure

```text
secure-platoon/
  config.yaml          # Global simulation, platoon, V2X, security, attack, IDS, and mode settings
  requirements.txt     # Free, open-source Python dependencies
  README.md
  src/
    config.py          # Loads config.yaml into typed dataclasses
    beacon.py          # Fixed Beacon dataclass + serialization
    platoon.py         # Vehicle dynamics + CACC/ACC controllers
    network.py         # Simulated V2X channel (latency, loss, 6G vs DSRC profiles)
    attacks.py         # Attack scheduler + injectors
    security.py        # CA, certs, signing, encryption, key ratchet, verification
    ids.py             # Rule-based IDS
    metrics.py         # Metric computation + CSV logging
    simulate.py        # Main loop wiring everything together
  experiments/
    run_all.py         # Batch experiment runner
    plots.py           # Result visualization
  dashboard/
    app.py             # Streamlit interactive dashboard
  tests/
    test_security.py   # Unit tests for cryptographic & security primitives
  results/             # Gitignored CSV and PNG outputs
```

## Design Rules

- **Python 3.11+** with free open-source libraries only (`numpy`, `scipy`, `pandas`, `matplotlib`, `cryptography`, `pyyaml`, `streamlit`, `pytest`).
- **Deterministic RNG:** A single global seed from `config.yaml` initializes a `numpy.random.Generator` that is passed explicitly across modules (no hidden global randomness).
- **Fixed Beacon Schema:** `sender_id`, `seq`, `timestamp`, `position`, `speed`, `accel`.
- **Code Quality:** Every module uses docstrings, type hints, and small focused functions.

## Setup (Virtual Environment)

Create and activate a Python 3.11+ virtual environment, install dependencies, and verify the test runner:

```powershell
# Windows (PowerShell)
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
pytest
```

```bash
# macOS / Linux
python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
pytest
```

## Dashboard

Launch the interactive Streamlit dashboard:

```bash
streamlit run dashboard/app.py
```

## Status

Simulation core, Sobol attacks, cryptographic layer, rule-based IDS/trust fallback, metrics, and Streamlit dashboard implemented.
