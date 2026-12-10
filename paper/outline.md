# 6-Page IEEE Conference Paper Outline

**Working Title:** *Crypto-Authenticated and IDS-Adaptive Cooperative Adaptive Cruise Control for Resilient V2X Platooning*

---

## I. Introduction (~0.75 page)
- Motivate cooperative platooning (CACC) throughput and fuel-efficiency benefits alongside safety risks when V2X beacons are spoofed, replayed, or dropped.
- Highlight the gap between standalone cryptographic authentication (which drops bad packets without graceful control degradation) and standalone heuristic IDS (which lacks sender non-repudiation and forward privacy).
- Summarize contributions: (1) a deterministic Python simulation framework (`secure-platoon`) with fixed beacon schema and seeded Sobol hybrid attacks; (2) a dual-path Ed25519 + ephemeral X25519/AES-256-GCM protection pipeline with one-way HKDF epoch key ratcheting; (3) a 6-rule radar-assisted IDS driving a recoverable 3-state trust machine and CACC-to-ACC fallback; and (4) paired evaluation across 6G and DSRC profiles.

## II. Related Work (~0.75 page)
- Survey V2X platoon security architectures (PKI/RSU pseudonym certificates, signcryption-inspired beacon protection, and epoch key rotation).
- Contrast string-stable CACC controllers against local radar-only ACC fallback under communication degradation.
- Position rule-based physical/cross-check IDS and trust state machines relative to prior cooperative driving anomaly detectors, noting the use of scrambled Sobol sequences for reproducible hybrid attack generation.

## III. Threat Model (~0.5 page)
- Define platoon assets: predecessor-to-follower CACC control beacons and follower-to-leader telemetry beacons carrying the 6-field beacon payload (`sender_id`, `seq`, `timestamp`, `position`, `speed`, `accel`).
- Specify attacker capabilities: network-level adversary holding no valid CA or vehicle private signing keys, able to drop packets (DoS), alter fields (deception), or re-inject previously captured packets (replay).
- Describe the seeded scrambled Sobol quasi-random attack scheduler (`scipy.stats.qmc.Sobol`, logged to `results/attack_log.csv`) generating multi-vehicle overlapping attack windows of `[X]`–`[X]` s duration.
- State trust assumptions: root CA/RSU and on-board forward-looking radar sensors are trusted; leader compromise exposes only the active epoch (`[X]`–`[X]` s) due to one-way key ratcheting.

## IV. System Architecture and Security Design (~1.25 pages)
- Present end-to-end architecture connecting CA/RSU, leader, followers, V2X channel, security verifier, IDS, and switchable CACC/ACC controllers.
- Detail the dual-path cryptographic design: Ed25519 certificate issuance/revocation and beacon signing on the predecessor-to-follower CACC link, plus ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM sealing (with `(epoch_id, sender_id)` AAD and unique 12-byte nonces) on the follower-to-leader path.
- Explain one-way HKDF epoch key ratcheting (`LeaderKeyManager.advance_epoch`) and its honest forward-secrecy boundary demonstrated in `results/forward_privacy.csv` (epoch `[X]` key cannot decrypt epoch `[X]` traffic, while decrypting epoch `[X]`).
- Describe the verification pipeline (`process_beacon`) and honest `ThreadPoolExecutor` parallel batch verification (`verify_batch`), noting wire overhead (`[X]` B unsecured vs. `[X]` B signed CACC and `[X]` B sealed leader-bound; Figure `results/figures/beacon_overhead.png`).

## V. IDS and Trust-Driven Fallback (~1.0 page)
- Specify the on-board radar sensor model and the 6 IDS rules (`crypto_reject`, `replay`, `physical_plausibility`, `cross_check`, `silence`, `rate_anomaly`) outputting `Alert(time, vehicle_id, rule_name, severity)`.
- Present the sliding-window trust state machine (`TRUSTED -> SUSPECT -> UNTRUSTED`) driven by alert counts and cumulative severity, with clean-period recovery (`recovery_clean_s = [X]` s) preventing permanent lockout (`results/trust_log.csv`).
- Detail runtime controller switching: followers transition from CACC to radar-only ACC when their immediate predecessor enters `SUSPECT` or `UNTRUSTED` and return to CACC upon recovery.

## VI. Evaluation (~1.25 pages)
- Describe the paired experimental protocol across four configurations (`none`, `crypto`, `crypto_ids`, `full`) and `[X]` seeds (`results/summary.csv`), evaluating safety, tracking accuracy, detection performance (`results/detection_table.csv`), verification scaling (`results/verify_scaling.csv`), and V2X profiles (`results/network_profiles.csv`).
- Report safety and spacing stability across configurations: collisions (`[X]` vs. `[X]`), minimum inter-vehicle gap (`[X]` m vs. `[X]` m; Figure `results/figures/collisions_and_min_gap.png`), spacing-error RMS (`[X]` m; Figure `results/figures/spacing_error_rms_boxplot.png`), post-attack recovery time (`[X]` s), and paired Wilcoxon signed-rank `p`-values (`p = [X]`).
- Report IDS detection metrics per attack type: TPR (`[X]`%), FPR (`[X]`), and mean detection latency (`[X]` s for DoS, `[X]` s for deception, `[X]` s for replay; Figure `results/figures/detection_latency_by_attack.png`).
- Report verification scaling from `[X]` to `[X]` vehicles (sequential `[X]` ms vs. parallel batch `[X]` ms; Figure `results/figures/verify_time_scaling.png`) and 6G vs. DSRC resilience (`[X]`% vs. `[X]`% PDR, `[X]` m vs. `[X]` m min gap; Figure `results/figures/network_6g_vs_dsrc.png`).

## VII. Limitations (~0.25 page)
- Software-only simulation with simplified 1D longitudinal kinematics and first-order actuator lag; no lateral dynamics or sensor noise.
- Fixed hand-tuned IDS thresholds and abstracted 6G/DSRC latency-loss profiles without PHY/MAC modeling.
- Standard-primitive construction inspired by signcryption (no formal proof) and worker-pool parallelized rather than algebraic Ed25519 batch verification.

## VIII. Conclusion (~0.25 page)
- Summarize key trade-offs observed between strict cryptographic rejection, IDS-triggered ACC fallback, communication byte overhead (`[X]` B), and latency across 6G and DSRC.
- Outline future work: adaptive/ML-assisted IDS thresholds, hardware-in-the-loop V2X radio evaluation, and formal protocol verification.
