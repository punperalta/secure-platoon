# PROGRESS — secure-platoon

## Step Checklist
- [x] Step 1
- [x] Step 2
- [x] Step 3a
- [x] Step 3b
- [x] Step 3c
- [x] Step 3d
- [x] Step 4a
- [x] Step 4b
- [x] Step 4c
- [x] Step 5
- [x] Step 6
- [x] Step 7
- [x] Step 8
- [x] Step 9
- [x] Step 10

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

### Step 2 — Attack module (Sobol scheduler, DoS, deception, replay)
- **Status:** DONE
- **What was built:** Added Sobol attack configuration fields (`num_events`, `min_duration_s`, `max_duration_s`, `attack_types`, `bias_speed`, `scale_accel`) in `config.yaml` and `src/config.py`; implemented `AttackScheduler` using `scipy.stats.qmc.Sobol(d=4, scramble=True, seed=rng)` with DoS (drop), deception (field offset/scale tampering with key-free invalidation hook for future secured mode), replay (legitimate packet capture and delayed re-injection), and ground-truth `attack_log.csv` export in `src/attacks.py`; wired `--attacks on/off`, `--seed`, `AttackScheduler`, and `attack_log.csv` into `src/simulate.py`; added `tests/test_attacks.py` and ran a 5-seed clean vs. attacked acceptance comparison (`results/clean_vs_attacked.png`).
- **Files touched:** `config.yaml`, `src/config.py`, `src/attacks.py`, `src/simulate.py`, `tests/test_attacks.py`, `PROGRESS.md`
- **How to run it:**
  - `.\venv\Scripts\python.exe -m src.simulate --attacks on --seed 42`
  - `.\venv\Scripts\pytest.exe`
- **Known bugs:** None (`tests/test_security.py` still has 4 skipped stubs from Step 0). With current `config.yaml` attack parameters (`bias_accel: 2.5`, `num_events: 10`, `max_duration_s: 6.0`), attacks double spacing-error RMS and shrink min gap to ~6.77 m but cause 0 collisions.
- **Next step:** Step 3a

### Step 3a — CA/RSU, vehicle certificates, and Ed25519 beacon signing
- **Status:** DONE
- **What was built:** Implemented `RejectReason` enum (`BAD_SIG`, `BAD_CERT`, `REVOKED`, `STALE`, `REPLAY_SEQ`, `DECRYPT_FAIL`, `UNKNOWN_EPOCH`), `CertificateAuthority` (`RSU` alias) with Ed25519 root keypair, serial-tracked `VehicleCertificate` issuance (`vehicle_id`, `public_key_bytes`, `valid_from`, `valid_to`, `serial`, `ca_signature`), revocation list, and `verify_cert`/`check_cert`; implemented `VehicleIdentity`, `sign_beacon`, `verify_beacon_sig`, and `verify_beacon_sig_reason` using canonical `Beacon.to_bytes()` serialization; added 5 non-trivial security tests in `tests/test_security.py` without touching `src/simulate.py`.
- **Files touched:** `src/security.py`, `tests/test_security.py`, `PROGRESS.md`
- **How to run it:**
  - `.\venv\Scripts\pytest.exe -v tests/test_security.py`
  - `.\venv\Scripts\pytest.exe -v`
- **Known bugs:** None.
- **Next step:** Step 3b

### Step 3b — Encryption and epoch key ratchet
- **Status:** DONE
- **What was built:** Added `SealedBeacon`, `OpenResult`, `LeaderKeyManager` (with honest forward-secrecy docstring, one-way HKDF-SHA256 key ratcheting via `advance_epoch()`, and explicit zeroing/dropping of old epoch private key material), `seal()` (ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM with unique 12-byte nonce and `(epoch_id, sender_id)` AAD), and `open()` (`UNKNOWN_EPOCH` and `DECRYPT_FAIL` handling) to `src/security.py` without rewriting Step 3a code; added 5 unit tests in `tests/test_security.py` including 10,000-seal nonce uniqueness.
- **Files touched:** `src/security.py`, `tests/test_security.py`, `PROGRESS.md`
- **How to run it:**
  - `.\venv\Scripts\pytest.exe -v tests/test_security.py`
  - `.\venv\Scripts\pytest.exe -v`
- **Known bugs:** None.
- **Next step:** Step 3c

### Step 3c — Acceptance pipeline, sequential vs. batch verification, and forward-privacy demo
- **Status:** DONE
- **What was built:** Added `SecurityReceiverState`, `ProcessResult`, `BatchVerifyResult`, `process_beacon()` (ordered epoch/AEAD decrypt -> sender binding -> `delta_T` freshness -> strict-monotonic `seq` -> cert/Ed25519 signature verification with per-stage `perf_counter` timings), `verify_sequential()`, `verify_batch()` (honest parallel batch processing: decrypt/parse all payloads first, verify certs and Ed25519 signatures in a `ThreadPoolExecutor` worker pool because `cryptography` exposes no algebraic Ed25519 batch verification primitive, then apply stateful freshness/seq checks in order), and `forward_privacy_demo()` (epochs 1–10 simulation demonstrating epoch-10 key theft cannot decrypt epoch 1–9 traffic, including epoch 3, while decrypting epoch 10). Added 4 tests in `tests/test_security.py`.
- **Files touched:** `src/security.py`, `tests/test_security.py`, `PROGRESS.md`
- **How to run it:**
  - `.\venv\Scripts\pytest.exe -v`
  - `.\venv\Scripts\python.exe -c "from src.security import forward_privacy_demo; print(forward_privacy_demo().to_string(index=False))"`
- **Known bugs:** None. Note: for small batch sizes, `verify_batch` may be slower than `verify_sequential` due to `ThreadPoolExecutor` pool creation overhead (no faked speedups).
- **Next step:** Step 3d

### Step 3d — Security integration in simulation loop
- **Status:** DONE
- **What was built:** Integrated cryptographic security into `src/simulate.py` (`--security on/off`) without changing `src/platoon.py` dynamics or existing `src/security.py` function signatures. Added wire serializers (`serialize_sealed_beacon`, `deserialize_sealed_beacon`, `serialize_signed_beacon`, `deserialize_signed_beacon`) in `src/security.py` and key-free secured-mode deception tampering (`SBv1:` tampered beacon with invalid old sig; `SLv1:` ciphertext byte flip) in `src/attacks.py`. Dual-path design choice: (1) follower-to-leader telemetry is signed, sealed via `seal()` with the leader's epoch public key, rotated every `epoch_length` seconds via `LeaderKeyManager.advance_epoch()`, and processed via `process_beacon()`; (2) predecessor-to-follower CACC beacons are signed with Ed25519 + CA cert (`sign_beacon`/`verify_beacon_sig_reason`) and checked for `delta_T` freshness (`STALE`) and strict monotonic `seq` (`REPLAY_SEQ`) before reaching the controller. Every accept/reject decision is logged to `results/security_log.csv`. Added `tests/test_integration.py` and ran a 5-seed security OFF vs. ON comparison under attacks.
- **Files touched:** `config.yaml`, `src/security.py`, `src/attacks.py`, `src/simulate.py`, `tests/test_integration.py`, `PROGRESS.md`
- **How to run it:**
  - `.\venv\Scripts\python.exe -m src.simulate --attacks on --security on --seed 42`
  - `.\venv\Scripts\pytest.exe -v`
- **Known bugs:** None. Under `security_on=True` without IDS/fallback (Steps 4a–4c), rejected beacons are safely dropped rather than consumed, so CACC holds the last valid predecessor acceleration until a fresh valid beacon arrives.
- **Next step:** Step 4a

### Step 4a — Rule-based IDS engine (detection rules only)
- **Status:** DONE
- **What was built:** Added per-rule IDS thresholds (`crypto_reject_threshold`, `replay_reject_threshold`, `max_implied_accel`, `max_gap_mismatch`, `silence_periods`, `rate_window_s`, `max_beacons_in_window`) to `config.yaml` and `IDSConfig` in `src/config.py`. Implemented `Alert(time, vehicle_id, rule_name, severity)`, `BeaconObservation`, and `RuleBasedIDS` (`IDS` alias) in `src/ids.py` with explicit radar sensor-model documentation and 6 rules: `crypto_reject`, `replay`, `physical_plausibility`, `cross_check` (dead-reckoned beacon gap vs. on-board radar gap), `silence`, and `rate_anomaly`. Added 7 unit tests (6 positive + 1 normal negative) in `tests/test_ids.py` and verified 0 false positives across 10 clean seeds (`42..51`).
- **Files touched:** `config.yaml`, `src/config.py`, `src/ids.py`, `tests/test_ids.py`, `PROGRESS.md`
- **How to run it:**
  - `.\venv\Scripts\pytest.exe -v tests/test_ids.py`
  - `.\venv\Scripts\pytest.exe -v`
- **Known bugs:** None.
- **Next step:** Step 4b

### Step 4b — Trust state machine and ACC fallback
- **Status:** DONE
- **What was built:** Added trust-window and recovery parameters (`trust_window_s`, `suspect_alert_threshold`, `suspect_severity_threshold`, `untrusted_alert_threshold`, `untrusted_severity_threshold`, `recovery_clean_s`) to `config.yaml` and `IDSConfig` in `src/config.py`. Implemented `TrustState` (`TRUSTED` -> `SUSPECT` -> `UNTRUSTED`), `TrustTransition`, and `TrustManager` with sliding-window count/severity escalation and clean-period recovery in `src/ids.py` without modifying Step 4a rule logic. Integrated `ids_on` and `fallback_on` independently in `src/simulate.py` (`--ids on/off`, `--fallback on/off`), switching followers `CACC -> ACC` when their predecessor is `SUSPECT` or `UNTRUSTED` and back `ACC -> CACC` upon recovery, logging all trust transitions and controller switches to `results/trust_log.csv`. Added state/recovery unit tests in `tests/test_ids.py` and end-to-end fallback/flag integration tests in `tests/test_integration.py`, plus 3-seed `crypto+IDS+fallback` acceptance runs.
- **Files touched:** `config.yaml`, `src/config.py`, `src/ids.py`, `src/simulate.py`, `tests/test_ids.py`, `tests/test_integration.py`, `PROGRESS.md`
- **How to run it:**
  - `.\venv\Scripts\python.exe -m src.simulate --attacks on --security on --ids on --fallback on --seed 42`
  - `.\venv\Scripts\pytest.exe -v`
- **Known bugs:** None.
- **Next step:** Step 4c

### Step 4c — Metrics evaluation and `--config` mode preset switch
- **Status:** DONE
- **What was built:** Implemented `AttackWindow`, `extract_attack_windows()`, `compute_detection_table()` (per-attack-type TPR, FPR defined as outside-any-attack-window alerts normalized by clean `(timestep, vehicle)` opportunities, and detection latency `alert.time - attack.start`), `compute_stability_recovery()` (time after each attack ends until max spacing error stays <= threshold for `hold_duration_s`), and `MetricsRecorder` in `src/metrics.py`. Added `--config {none,crypto,crypto_ids,full}` (`apply_config_preset`) and `--config-file` in `src/simulate.py`, recording all emitted alerts and exporting `results/detection_table.csv`. Added hand-built unit tests in `tests/test_metrics.py` and ran the 3-seed `full` acceptance table (`seeds 42..44`).
- **Files touched:** `src/metrics.py`, `src/simulate.py`, `tests/test_metrics.py`, `PROGRESS.md`
- **How to run it:**
  - `.\venv\Scripts\python.exe -m src.simulate --config full --attacks on --seed 42`
  - `.\venv\Scripts\pytest.exe -v`
- **Known bugs:** None. Under attacks in `full` mode, post-window transient alerts (e.g., `silence` firing briefly after `w.end` before the next scheduled beacon arrives) account for small non-zero `fpr` (`~0.0018`–`0.0024`), while clean runs have `0` alerts.
- **Next step:** Step 5

### Step 5 — Streamlit interactive dashboard
- **Status:** DONE
- **What was built:** Implemented `dashboard/app.py` with wide layout, consistent palette, sidebar controls (`config` preset `none`/`crypto`/`crypto_ids`/`full`, `network profile` `6g`/`dsrc`, `seed`, `attacks` toggle, and a `Run simulation` subprocess button launching `python -m src.simulate`), and 6 titled panels: (1) Speed & Gap per vehicle with shaded attack intervals from `attack_log.csv`; (2) Attack vs. Alert timeline; (3) Per-vehicle trust status heatmap over time from `trust_log.csv`; (4) Metric cards (collisions, min gap, spacing RMS, TPR, FPR, mean detection latency); (5) Crypto overhead (live-measured Ed25519 sign/verify and sequential vs. parallel batch timings via `src.security`); (6) Reject reasons bar chart from `security_log.csv`. Added `streamlit run dashboard/app.py` instructions to `README.md`. Left all `src/` files untouched.
- **Files touched:** `dashboard/app.py`, `README.md`, `PROGRESS.md`
- **How to run it:**
  - `.\venv\Scripts\streamlit.exe run dashboard/app.py`
- **Known bugs:** None. Note on `src/` export gaps (left untouched as requested): (a) `src/simulate.py` does not export raw `Alert` rows (`results/alerts_log.csv`), so Panel 2 falls back to `trust_log.csv` transitions and `security_log.csv` rejections; (b) `src/simulate.py` does not export crypto sign/verify or seq-vs-batch timings, so Panel 5 measures them live via `src.security`.
- **Next step:** Step 6

### Step 6 — Batch experiments, scaling, 6G vs. DSRC, and publication figures
- **Status:** DONE
- **What was built:** Implemented `experiments/run_all.py` (`--seeds N`, `--quick`, `--results-dir`, `--workers`) running: (1) paired 4-config (`none`, `crypto`, `crypto_ids`, `full`) x N-seed matrix with identical Sobol attack schedules per seed, multiprocessing, and resumable skipping of completed `(config, seed)` rows in `results/summary.csv`; (2) sequential vs. parallel batch verification scaling for sizes `[5, 10, 20, 30, 50]` -> `results/verify_scaling.csv`; (3) 6G vs. DSRC comparison (`full` mode) -> `results/network_profiles.csv`; (4) forward-privacy demo table -> `results/forward_privacy.csv`. Implemented `experiments/plots.py` generating 6 publication-ready 300-dpi PNG + PDF figures in `results/figures/` (`collisions_and_min_gap`, `spacing_error_rms_boxplot`, `detection_latency_by_attack`, `verify_time_scaling`, `beacon_overhead`, `network_6g_vs_dsrc`), printing a Markdown summary table and paired Wilcoxon signed-rank p-values (`none` vs. `full`). Ran only `--quick` (3 seeds) + `plots.py` as requested.
- **Files touched:** `experiments/run_all.py`, `experiments/plots.py`, `PROGRESS.md`
- **How to run it:**
  - `.\venv\Scripts\python.exe experiments/run_all.py --quick`
  - `.\venv\Scripts\python.exe experiments/run_all.py --seeds 20`
  - `.\venv\Scripts\python.exe experiments/plots.py`
- **Known bugs:** None. With `--quick` (3 seeds), paired Wilcoxon tests (`none` vs. `full`) are not statistically significant (`p = 1.0000` for collisions, `p = 0.5000` for min gap, `p = 0.7500` for spacing RMS); run `--seeds 20` for full sample size.
- **Next step:** Step 7

### Step 7 — Documentation, Makefile, and IEEE conference paper outline
- **Status:** DONE
- **What was built:** Created `Makefile` (`run`, `test`, `dashboard` targets); updated `README.md` with Mermaid architecture diagram (CA/RSU, leader, followers, attacker, IDS, controller, data flow), setup/Makefile instructions, observed 3-seed results summary table from `results/summary.csv`, and an explicit Limitations section; created 6-page IEEE conference outline in `paper/outline.md` referencing real result CSVs and figure filenames with `[X]` placeholders for final full-run metrics. Zero code files modified.
- **Files touched:** `Makefile`, `README.md`, `paper/outline.md`, `PROGRESS.md`
- **How to run it:**
  - `.\venv\Scripts\pytest.exe -v`
  - `make test` (when `make` and activated `venv` are on `PATH`)
- **Known bugs:** None.
- **Next step:** Complete (run `python experiments/run_all.py --seeds 20 && python experiments/plots.py` to populate full 20-seed paper metrics).

### Step 8 — Fix evaluation metrics, alerts_log.csv export, and dashboard fixes
- **Status:** DONE
- **What was built:** Added `stability_error_threshold` (`0.5`) and `stability_hold_s` (`1.0`) to `config.yaml` and `SimulationConfig` in `src/config.py`. Implemented `SafetyMetrics` (`worst_spacing_error`, `min_time_headway_s` for moving samples `speed > 2.0 m/s`, `attack_window_min_gap_m` over `[start, end + 5.0]`, and documented legacy `min_gap_confounded_m`), `StabilityRecoveryResult` (`compute_stability_recovery_details` checking disturbance and full continuous hold period, returning `0.0` with `"not disturbed"` when spacing error never exceeded threshold and eliminating sub-timestep `< dt` artifacts), `compute_clean_fpr_per_min`, `compute_fallback_duty_cycle` (overall and per-follower ACC %), and explicit per-attack-type "detected" definitions in `src/metrics.py` docstrings (crypto rejects for deception/replay; IDS `silence`/`rate_anomaly` for DoS). Added `results/alerts_log.csv` export (`time`, `vehicle_id`, `rule_name`, `severity`) and Step 8 summary metrics to `src/simulate.py` without altering `src/platoon.py`, `src/security.py`, or `src/ids.py` rule logic. Updated `dashboard/app.py` (relabelled trust heatmap rows as `Pred 0 (Leader)`..`Pred 4 (Follower 4)`, rounded two-row metric cards with explicit units and ACC duty cycle, and plotted real per-rule IDS alerts from `alerts_log.csv`), `experiments/run_all.py`, and `experiments/plots.py`. Added 4 hand-built unit/integration tests with known answers in `tests/test_metrics.py`.
- **Files touched:** `config.yaml`, `src/config.py`, `src/metrics.py`, `src/simulate.py`, `dashboard/app.py`, `experiments/run_all.py`, `experiments/plots.py`, `tests/test_metrics.py`, `PROGRESS.md`
- **How to run it:**
  - `.\venv\Scripts\pytest.exe -v`
  - `.\venv\Scripts\python.exe -m src.simulate --config full --attacks on --seed 42`
  - `.\venv\Scripts\streamlit.exe run dashboard/app.py`
- **Known bugs:** None. Note: existing `results/summary.csv` and `results/network_profiles.csv` on disk predate Step 8 and do not yet contain the new Step 8 columns until `experiments/run_all.py` is re-run on a fresh/updated CSV (after Step 9 & Step 10). Under `full` seed 42, attacks ending during the final braking-to-stop phase (`t >= 59 s`) leave a static standstill gap offset of `8.38 m` (`-1.62 m` spacing error) after speed hits `0`, so `stability_status` reports `"unrecovered"` for those trailing stop-phase windows.
- **Next step:** Step 9 (Insider attack)

### Step 9 — Insider attack and stolen-credential delayed revocation
- **Status:** DONE
- **What was built:** Added config-controlled `insider` and `stolen_credential` attack support in `config.yaml` and `AttackConfig` (`src/config.py`): added `"insider"` to `attack_types`, intensity parameters (`insider_bias_accel: 2.5`, `insider_bias_speed: -3.0`, `insider_bias_position: 3.5`, `insider_scale_accel: 1.0`), and revocation controls (`stolen_credential: false`, `revocation_delay_s: 1.5`). Extended `AttackScheduler` (`src/attacks.py`) to target compromised followers (`1..n_followers-1`), falsify beacons (`tamper_insider_beacon`, `falsify_insider_payload`), log ground truth to `attack_log.csv`, and invoke valid-credential signing/sealing and delayed CA revocation hooks. Wired insider signing/sealing and lazy deterministic `stolen_identities` revocation into `src/simulate.py`, adding `--attack-type` and `--stolen-credential` CLI flags. Updated `src/metrics.py` (`compute_detection_table` docstrings and default `"insider"` row), `dashboard/app.py` (`ATTACK_COLORS` legends + sidebar `Attack Type` selector), `experiments/run_all.py` (`latency_insider_s`), and `experiments/plots.py`. Added integration tests in `tests/test_integration.py` verifying `process_beacon()` acceptance, crypto-only non-detection, IDS `physical_plausibility` + `cross_check` detection, fallback mitigation, delayed `REVOKED` enforcement in `stolen_credential`, and zero alerts on clean runs.
- **Files touched:** `config.yaml`, `src/config.py`, `src/attacks.py`, `src/simulate.py`, `src/metrics.py`, `dashboard/app.py`, `experiments/run_all.py`, `experiments/plots.py`, `tests/test_integration.py`, `PROGRESS.md`
- **How to run it:**
  - `.\venv\Scripts\pytest.exe -v`
  - `.\venv\Scripts\python.exe -m src.simulate --config crypto --attacks on --attack-type insider --seed 42`
  - `.\venv\Scripts\python.exe -m src.simulate --config full --attacks on --attack-type insider --seed 42`
  - `.\venv\Scripts\python.exe -m src.simulate --config full --attacks on --attack-type stolen_credential --seed 42`
- **Known bugs:** None. Observation on default `insider_bias_accel=2.5` (seed 42): `full` improves `Atk-win min gap` (`7.79 m` vs `6.99 m`), `Min THW` (`1.15 s` vs `1.10 s`), and `Stability` (`0.64 s` vs `3.26 s`) compared to `crypto`, while `Worst spacing err` (`5.33 m` vs `3.45 m`) and `Spacing RMS` (`1.106 m` vs `0.988 m`) are higher due to radar-only ACC tracking leader braking transients more loosely; at higher intensity (`insider_bias_accel=4.0`), `full` also lowers `Worst spacing err` below `crypto`.
- **Next step:** Step 10 (Attack-intensity sweep and per-attack-type comparison)

### Step 10 — Attack-intensity sweep, per-attack comparison, and 100+ repeat crypto microbenchmark
- **Status:** DONE
- **What was built:** Extended `experiments/run_all.py` with: (1) `run_intensity_sweep()` sweeping deception/insider `bias_accel` over `[1.0, 2.5, 4.0, 6.0]` m/s^2 across all 4 configs (`none`, `crypto`, `crypto_ids`, `full`) x N seeds (paired) -> `results/intensity_sweep.csv` (including `collisions`, `had_collision`, `worst_spacing_error`, `min_time_headway_s`, `attack_window_min_gap_m`, `spacing_error_rms`, `fallback_duty_cycle_pct`); (2) `run_per_attack_comparison()` evaluating each attack type alone (`dos`, `deception`, `replay`, `insider`) across all 4 configs x N seeds -> `results/per_attack.csv`; (3) updated `run_verify_scaling()` to repeat Ed25519 sign, full-pipeline verify (`verify_sequential`), and parallel batch verify (`verify_batch`) 100+ times by default (`n_repeats=100`, `10` under `--quick`) for platoon sizes `[5, 10, 20, 30, 50]` with mean and 95% t-confidence intervals; (4) added `--quick`, `--crypto-repeats`, and `--only` CLI flags plus schema validation in `run_paired_matrix()` so stale pre-Step-8 `summary.csv` rows are automatically refreshed. Extended `experiments/plots.py` with `_plot_intensity_sweep()` (`intensity_sweep.{png,pdf}`), `_plot_per_attack_comparison()` (`per_attack_comparison.{png,pdf}`), CI error bars on `verify_time_scaling`, `print_crypto_scaling_table()`, and `--quick` support. Added `tests/test_experiments.py` and ran only a `--quick` smoke test (`2` seeds, `10` crypto repeats) without launching the full 20-seed / 100-repeat job.
- **Files touched:** `experiments/run_all.py`, `experiments/plots.py`, `tests/test_experiments.py`, `PROGRESS.md`
- **How to run it:**
  - `.\venv\Scripts\pytest.exe -v`
  - Quick smoke test: `.\venv\Scripts\python.exe experiments/run_all.py --quick; .\venv\Scripts\python.exe experiments/plots.py --quick`
  - Full paper run (20 seeds, 100 crypto repeats, 300-dpi PNG + PDF): `.\venv\Scripts\python.exe experiments/run_all.py --seeds 20 --crypto-repeats 100; .\venv\Scripts\python.exe experiments/plots.py`
- **Known bugs:** None. Smoke-test `results/` CSVs currently hold `--quick` outputs (`n=2` seeds, `10` crypto repeats); run the full command in your own terminal before populating final `[X]` paper numbers.
- **Next step:** Run full 20-seed / 100-repeat experiment (`python experiments/run_all.py --seeds 20 --crypto-repeats 100 && python experiments/plots.py`), fill `[X]` placeholders in `paper/outline.md`, and finalize git tag for paper results.

### Cleanup — Remove DSRC profile (keep 6G-only V2X channel)
- **Status:** DONE
- **What was built:** Removed the `dsrc` profile and all 6G-vs-DSRC comparison code/UI/documentation across the project, pinning the V2X channel strictly to `6g` (`1–5 ms` latency, `0.1%` packet loss). Removed `dsrc` from `config.yaml`, replaced the Network Profile dropdown in `dashboard/app.py` with a 6G caption, removed `_run_profile_task`, `run_network_profiles`, and `--only profiles` from `experiments/run_all.py`, removed `_plot_network_profiles` from `experiments/plots.py`, cleaned stale `results/network_profiles.csv` and `results/figures/network_6g_vs_dsrc.*`, and updated `src/network.py`, `README.md`, and `paper/outline.md`.
- **Files touched:** `config.yaml`, `src/network.py`, `dashboard/app.py`, `experiments/run_all.py`, `experiments/plots.py`, `README.md`, `paper/outline.md`, `PROGRESS.md`
- **How to run it:**
  - `.\venv\Scripts\pytest.exe -v`
  - `.\venv\Scripts\python.exe -m src.simulate --config full --attacks on --seed 42`
  - `.\venv\Scripts\python.exe experiments/plots.py`
- **Known bugs:** None.
- **Next step:** Populate `[X]` placeholders in `paper/outline.md` from the 20-seed / 100-repeat `results/` outputs and finalize paper commit/tag.

### Enhancement — Follower-to-Follower (F2F) CACC Encryption
- **Status:** DONE
- **What was built:** Extended confidentiality and forward-private epoch key ratcheting to the predecessor-to-follower (`follower_rx`) CACC beacon path so **both** follower-to-follower (`sid -> sid + 1`) and follower-to-leader (`fid -> 0`) beacons are signed with Ed25519 and sealed (`SLv1:`) using ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM. Added per-follower `LeaderKeyManager` and `SecurityReceiverState` instances in `_init_security_context` (`src/simulate.py`), ratcheted all follower epoch keys alongside the leader key every `epoch_length` seconds, updated `_verify_follower_packet` to decrypt and verify via `process_beacon()`, updated `RuleBasedIDS._CRYPTO_REJECTS` (`src/ids.py`) to include `DECRYPT_FAIL` and `UNKNOWN_EPOCH`, updated `AttackScheduler` (`src/attacks.py`) insider sealing to encrypt under the target receiver's epoch key, updated `experiments/run_all.py` (`bytes_per_beacon = 338 B`), `experiments/plots.py`, `README.md`, and `paper/outline.md`, and added `test_f2f_beacons_are_encrypted_and_epoch_ratcheted` in `tests/test_integration.py`.
- **Files touched:** `src/simulate.py`, `src/ids.py`, `src/attacks.py`, `experiments/run_all.py`, `experiments/plots.py`, `README.md`, `paper/outline.md`, `tests/test_integration.py`, `PROGRESS.md`
- **How to run it:**
  - `.\venv\Scripts\pytest.exe -v`
  - `.\venv\Scripts\python.exe -m src.simulate --config full --attacks on --seed 42`
- **Known bugs:** None. Note: existing `results/summary.csv`, `results/intensity_sweep.csv`, and `results/per_attack.csv` on disk were generated before F2F encryption (`bytes_per_beacon = 254 B`); re-run `experiments/run_all.py --seeds 20 --crypto-repeats 100` (after clearing old `summary.csv`/`intensity_sweep.csv`/`per_attack.csv`) and `experiments/plots.py` to refresh final paper CSVs with `338 B` F2F overhead.
- **Next step:** Re-run full 20-seed experiments if refreshing CSVs with `338 B` F2F encryption, populate `[X]` in `paper/outline.md`, and commit/push.

### Cleanup — Remove Panel 5 and sequential/parallel batch verification
- **Status:** DONE
- **What was built:** Removed Panel 5 (`5. Crypto Overhead (Sign/Verify & Sequential vs. Batch)`) from `dashboard/app.py` (renumbered Panel 6 `Security Reject Reasons` to Panel 5 full-width) and completely removed sequential and parallel batch verification (`verify_sequential`, `verify_batch`, `BatchVerifyResult`, `_verify_sig_task`, `_expand_times`, `verify_scaling.csv`, `verify_time_scaling`, `verify_time_per_msg_ms`, `--crypto-repeats`, `--only crypto`) across `src/security.py`, `experiments/run_all.py`, `experiments/plots.py`, `tests/test_security.py`, `tests/test_experiments.py`, `README.md`, and `paper/outline.md`. Retained wire overhead reporting (`40 B` vs `338 B` per beacon) and `beacon_overhead` plots. Removed stale `results/verify_scaling.csv` and `results/figures/verify_time_scaling.*`.
- **Files touched:** `dashboard/app.py`, `src/security.py`, `experiments/run_all.py`, `experiments/plots.py`, `tests/test_security.py`, `tests/test_experiments.py`, `README.md`, `paper/outline.md`, `PROGRESS.md`
- **How to run it:**
  - `.\venv\Scripts\pytest.exe -v`
  - `.\venv\Scripts\python.exe -c "import dashboard.app as app; print('dashboard loaded OK')"`
  - `.\venv\Scripts\python.exe experiments/plots.py --quick`
- **Known bugs:** None.
- **Next step:** Commit changes and re-run experiments/plots if updating CSVs on disk.
