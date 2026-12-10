# PROGRESS — secure-platoon

## Step Checklist
- [x] Step 1
- [ ] Step 2
- [ ] Step 3a
- [ ] Step 3b
- [ ] Step 3c
- [ ] Step 3d
- [ ] Step 4a
- [ ] Step 4b
- [ ] Step 4c
- [ ] Step 5
- [ ] Step 6
- [ ] Step 7

## Known bugs
None.

## Session Log

### Step S — Project memory, venv, and git setup
- **Status:** DONE
- **What was built:** Created `CONTEXT.md` (project rules and closing ritual) and `PROGRESS.md` (unchecked checklist for steps `1`–`7` and `Known bugs` section), ensured `.gitignore` ignores `venv/`, `__pycache__/`, `.pytest_cache/`, `results/*`, `*.py[cod]`, and `.env`, added virtual-environment setup instructions in `README.md`, created `venv/` and installed `requirements.txt`, verified `pytest` runs cleanly, and ran `git init`.
- **Files touched:** `CONTEXT.md`, `PROGRESS.md`, `.gitignore`, `README.md`
- **How to run it:**
  - `.\venv\Scripts\Activate.ps1` (Windows PowerShell)
  - `pytest`
- **Known bugs:** None (`tests/test_security.py` currently has 4 skipped stub tests from the initial skeleton, so `pytest` collects 4 skipped tests instead of 0).
- **Next step:** Step 1

### Step 1 — Platoon dynamics, network, baseline run
- **Status:** DONE
- **What was built:** Implemented `load_config` and `PlatoonConfig` (`tau`, `leader_profile`) in `src/config.py` and `config.yaml`; implemented canonical `struct` serialization in `src/beacon.py`; implemented 1D longitudinal platoon kinematics with first-order actuator lag, leader speed profile, CACC, runtime-switchable fallback ACC, and collision detection in `src/platoon.py`; implemented `V2XChannel` with 6G/DSRC latency & loss profiles, a `heapq` time-sorted buffer, and attacker `set_hook`/`inject` hooks in `src/network.py`; implemented the clean baseline loop saving `results/baseline.csv`, `results/speed_vs_time.png`, and `results/gap_vs_time.png` in `src/simulate.py`; added `pyproject.toml` and `tests/test_platoon.py`.
- **Files touched:** `config.yaml`, `pyproject.toml`, `src/config.py`, `src/beacon.py`, `src/platoon.py`, `src/network.py`, `src/simulate.py`, `tests/test_platoon.py`, `PROGRESS.md`
- **How to run it:**
  - `.\venv\Scripts\python.exe -m src.simulate`
  - `.\venv\Scripts\pytest.exe`
- **Known bugs:** None (`tests/test_security.py` still has 4 skipped stubs from Step 0).
- **Next step:** Step 2
