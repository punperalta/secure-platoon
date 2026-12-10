# secure-platoon

A Python 3.11+ simulation framework for studying **secure Cooperative Adaptive Cruise Control (CACC) vehicle platooning** over V2X networks (6G vs. DSRC), Sobol-scheduled hybrid cyberattacks, certificate-backed authentication with epoch key ratcheting, a 6-rule Intrusion Detection System (IDS) with trust-driven ACC fallback, and an interactive Streamlit dashboard.

## Architecture

```mermaid
flowchart LR
    CA["CA / RSU (Ed25519 Root & Revocation)"] -->|Issues & Verifies Certs| Leader["Leader (0) + KeyManager (X25519 Ratchet)"]
    CA -->|Issues Certs| Followers["Followers 1..N"]
    Followers -->|"Signed Beacons (i -> i+1)"| Channel["V2X Channel (6G / DSRC)"]
    Followers -->|"Sealed Telemetry (X25519 + AES-GCM)"| Channel
    Leader -->|"Signed Leader Beacons (0 -> 1)"| Channel
    Attacker["Sobol Attack Injector (DoS / Deception / Replay)"] -->|"Drop / Tamper / Replay"| Channel
    Channel -->|"Follower Link Verify (Sig, Cert, delta_T, Seq)"| Controller["Switchable Controller (CACC / Radar ACC)"]
    Channel -->|"Leader Verify (process_beacon)"| SecurityLog["results/security_log.csv"]
    Channel -->|"Accept/Reject + On-Board Radar Gaps"| IDS["RuleBasedIDS + TrustManager"]
    IDS -->|"TRUSTED / SUSPECT / UNTRUSTED"| Controller
    IDS -->|"Trust & Switch Events"| TrustLog["results/trust_log.csv"]
    Controller -->|"1D Longitudinal Kinematics"| Platoon["Platoon State & Telemetry CSVs"]
```

## Project Structure

```text
secure-platoon/
  config.yaml          # Simulation, dynamics, V2X, security, attack, IDS, and mode flags
  Makefile             # make run / make test / make dashboard
  requirements.txt     # Free, open-source Python dependencies
  README.md
  paper/
    outline.md         # 6-page IEEE conference paper outline
  src/
    config.py          # Typed dataclasses & YAML loader
    beacon.py          # Fixed 6-field Beacon dataclass + canonical struct serialization
    platoon.py         # 1D longitudinal dynamics, CACC & fallback radar ACC
    network.py         # V2X channel (6G/DSRC latency & packet loss, time-sorted buffer)
    attacks.py         # Seeded scrambled Sobol scheduler + DoS/deception/replay injectors
    security.py        # Ed25519 CA/certs, X25519+HKDF+AES-GCM seal/open, epoch ratchet
    ids.py             # 6-rule IDS + sliding-window TrustManager with recovery
    metrics.py         # TPR/FPR/latency & post-attack stability recovery metrics
    simulate.py        # Main loop + --config presets (none/crypto/crypto_ids/full)
  experiments/
    run_all.py         # Paired multi-seed benchmark, scaling, 6G vs DSRC, forward privacy
    plots.py           # 300-dpi PNG & PDF figures + Wilcoxon summary
  dashboard/
    app.py             # Streamlit interactive dashboard
  tests/               # Pytest unit & integration suite
  results/             # Gitignored CSV and PNG/PDF outputs
```

## Setup & Usage

### 1. Virtual Environment

```powershell
# Windows (PowerShell)
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

```bash
# macOS / Linux
python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 2. Makefile Shortcuts (with venv active)

- `make run`: runs `python -m src.simulate --config full --attacks on --seed 42`
- `make test`: runs `pytest -v`
- `make dashboard`: runs `streamlit run dashboard/app.py`

### 3. Batch Experiments & Dashboard

```bash
python experiments/run_all.py --quick     # 3-seed smoke run
python experiments/run_all.py --seeds 20  # Full 20-seed paired benchmark
python experiments/plots.py               # Generate figures/ + Wilcoxon stats
streamlit run dashboard/app.py            # Launch Streamlit dashboard
```

## Results Summary (`results/summary.csv`, 3-Seed Quick Run: Seeds 42–44)

Observed averages across 3 paired seeds under Sobol hybrid attacks (6G profile; run `python experiments/run_all.py --seeds 20` for full 20-seed statistics):

| Config | Collisions | Min Gap (m) | Spacing RMS (m) | Time to Stability (s) | TPR | FPR | Verify Time / Msg (ms) | Wire Bytes / Beacon |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `none` | 0.00 | 7.041 | 0.8011 | 1.355 | N/A | N/A | 0.000 | 40 B |
| `crypto` | 0.00 | 10.000 | 0.4900 | 0.452 | N/A | N/A | 1.064 | 254 B (CACC) / 338 B (leader) |
| `crypto_ids` | 0.00 | 10.000 | 0.4900 | 0.452 | 1.000 | 0.00167 | 1.008 | 254 B (CACC) / 338 B (leader) |
| `full` | 0.00 | 8.067 | 0.8598 | 0.005 | 1.000 | 0.00156 | 0.890 | 254 B (CACC) / 338 B (leader) |

## Limitations

- **Simulation only:** Results are generated entirely in software simulation without hardware-in-the-loop radios, real ECUs, or physical vehicle testbeds.
- **Simplified vehicle dynamics:** Platoon motion uses 1D longitudinal kinematics with first-order actuator lag (`tau`), omitting lateral steering, tire slip, road grade, and sensor noise.
- **Rule-based IDS with hand-tuned thresholds:** The 6-rule IDS and sliding-window trust parameters in `config.yaml` are fixed thresholds rather than adaptive or learned detectors.
- **Abstracted 6G vs. DSRC channel:** V2X profiles (`6g` and `dsrc`) are modeled strictly through latency bounds and packet-loss probabilities, without PHY/MAC contention, fading, or congestion scheduling.
- **Cryptographic design scope:** The protection pipeline is inspired by a signcryption-style workflow but is composed from standard `cryptography` primitives (Ed25519 signatures, ephemeral X25519 ECDH, HKDF-SHA256, and AES-256-GCM) and has no formal security proof.
- **Parallelized (not algebraic) batch verification:** Because `cryptography` exposes no algebraic Ed25519 batch verification primitive, `verify_batch` parallelizes individual signature checks across a `ThreadPoolExecutor` worker pool after decryption and parsing.
