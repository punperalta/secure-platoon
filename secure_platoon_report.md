# Secure Platoon: Technical Report on Crypto-Authenticated & IDS-Adaptive Cooperative Adaptive Cruise Control

**Project Repository:** `secure-platoon`  
**Scope:** End-to-end simulation, defense-in-depth security architecture, 6-rule Intrusion Detection System (IDS), trust-driven controller fallback, and empirical evaluation over a 6G V2X channel.

---

## 1. Problem Statement & Research Motivation

Cooperative Adaptive Cruise Control (CACC) links automated vehicles into a tightly coupled string ("platoon") by combining on-board forward-looking radar with wireless Vehicle-to-Everything (V2X) cooperative awareness beacons. Compared to radar-only Adaptive Cruise Control (ACC), feeding the preceding vehicle's instantaneous acceleration forward into each follower's control law improves string stability, tightens inter-vehicle spacing, and reduces braking/acceleration lag down the platoon.

However, relying on wireless V2X beacons introduces a coupled cyber-physical vulnerability:

1. **External Packet Attacks (Key-Free Adversary):** An adversary on the wireless channel can drop beacons (Denial of Service / jamming), tamper with kinematic fields such as position, speed, or acceleration (Deception), or re-inject previously recorded valid packets (Replay). Without cryptographic verification, corrupted or delayed state data feeds directly into the CACC law, destabilizing spacing or inducing rear-end collisions.
2. **Limits of Cryptography Alone:** Standard PKI certificates, digital signatures, and authenticated encryption block external tampering and replay, yet fail along two dimensions:
   - **Compromised Insiders:** An attacker holding valid cryptographic credentials (either a compromised platoon participant or a holder of a recently stolen certificate prior to CA revocation) signs and encrypts physically false kinematics that pass every cryptographic, certificate, and freshness check.
   - **No Graceful Control Adaptation:** Pure cryptographic rejection drops invalid packets without transitioning the vehicle into a safe local control regime, leaving followers holding stale CACC feedforward values during sustained attacks or communication loss.
3. **Limits of Heuristic IDS Alone:** Standalone kinematic/behavioral intrusion detectors cannot provide sender non-repudiation, confidentiality, or epoch-bounded forward privacy against key compromise.

**Project Objective:** Design, implement, and empirically evaluate a deterministic simulation framework (`secure-platoon`) that pairs **symmetric dual-path authenticated encryption + HKDF epoch key ratcheting** (Layer 1) with a **radar-assisted 6-rule behavioral IDS and recoverable 3-state trust fallback controller** (Layer 2), quantified against paired multi-seed hybrid cyberattacks over a 6G V2X link.

---

## 2. System Architecture & Project Components

The codebase is organized as modular Python 3.11+ packages controlled by a single YAML source of truth ([config.yaml](file:///C:/Users/mishr/Desktop/minor/secure-platoon/config.yaml)) and typed dataclasses ([src/config.py](file:///C:/Users/mishr/Desktop/minor/secure-platoon/src/config.py)).

### 2.1 End-to-End Architecture Diagram

```mermaid
flowchart LR
    CA["Certificate Authority / RSU (Ed25519 Root + Revocation)"] -->|"Issues & Checks VehicleCerts"| Leader["Leader Vehicle 0"]
    CA -->|"Issues & Checks VehicleCerts"| Followers["Followers 1..5"]

    Leader -->|"Sealed F2F Beacon 0->1 (SLv1: 338 B)"| Channel["6G V2X Channel (1-5 ms, 0.1% loss)"]
    Followers -->|"Sealed F2F Beacons i->i+1 (SLv1: 338 B)"| Channel
    Followers -->|"Sealed Telemetry i->0 (SLv1: 338 B)"| Channel

    Attacker["Sobol AttackScheduler (DoS / Deception / Replay / Insider / Stolen Cred)"] -->|"Drop / Tamper / Replay / Falsify"| Channel

    Channel -->|"Follower & Leader Packets"| Verify["Layer 1: process_beacon (Epoch ECDH + AES-GCM + Delta_T + Seq + CA + Ed25519)"]
    Verify -->|"security_log.csv"| SecLog["7 RejectReason Codes"]
    Verify -->|"Accepted / Rejected Observations"| IDS["Layer 2: RuleBasedIDS (6 Rules + On-Board Radar Gaps)"]
    Verify -->|"Latest Valid Predecessor Beacon"| Ctrl["Switchable Controller (CACC / Radar ACC)"]

    IDS -->|"Alerts (alerts_log.csv)"| Trust["TrustManager (TRUSTED / SUSPECT / UNTRUSTED)"]
    Trust -->|"SUSPECT or UNTRUSTED -> Fallback ACC (trust_log.csv)"| Ctrl
    Ctrl -->|"1D Kinematics (tau = 0.25 s)"| Platoon["Platoon State & Telemetry CSVs"]
```

### 2.2 Module-by-Module Breakdown

| Layer / Role | Module | Key Responsibility |
| --- | --- | --- |
| **Configuration & Schema** | [src/config.py](file:///C:/Users/mishr/Desktop/minor/secure-platoon/src/config.py), [src/beacon.py](file:///C:/Users/mishr/Desktop/minor/secure-platoon/src/beacon.py) | Loads `config.yaml` into frozen dataclasses; defines canonical 40-byte big-endian `Beacon` struct (`sender_id, seq, timestamp, position, speed, accel`). |
| **Platoon Physics & Control** | [src/platoon.py](file:///C:/Users/mishr/Desktop/minor/secure-platoon/src/platoon.py) | 1D longitudinal dynamics with actuator lag `tau = 0.25 s`, acceleration clamping `[-5.0, 3.0] m/s^2`, CACC controller, radar-only ACC fallback, and collision detection (`gap <= 0.0`). |
| **V2X Network** | [src/network.py](file:///C:/Users/mishr/Desktop/minor/secure-platoon/src/network.py) | Discrete-event `V2XChannel` using a `heapq` time-sorted buffer with 6G latency (`1.0–5.0 ms` uniform), `0.1%` packet loss, and attacker `PacketHook`. |
| **Threat Injector** | [src/attacks.py](file:///C:/Users/mishr/Desktop/minor/secure-platoon/src/attacks.py) | Deterministic 4D scrambled Sobol scheduler (`scipy.stats.qmc.Sobol`) generating overlapping attack windows for `dos`, `deception`, `replay`, `insider`, and `stolen_credential`. |
| **Layer 1: Cryptography** | [src/security.py](file:///C:/Users/mishr/Desktop/minor/secure-platoon/src/security.py) | `CertificateAuthority`, `VehicleIdentity`, Ed25519 signatures, ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM sealing (`SLv1:`), and one-way HKDF epoch key ratcheting (`LeaderKeyManager`). |
| **Layer 2: IDS & Trust** | [src/ids.py](file:///C:/Users/mishr/Desktop/minor/secure-platoon/src/ids.py) | Stateful 6-rule `RuleBasedIDS` + on-board radar cross-check and sliding-window `TrustManager` with clean-period recovery. |
| **Orchestration & Presets** | [src/simulate.py](file:///C:/Users/mishr/Desktop/minor/secure-platoon/src/simulate.py) | Wires the simulation loop, applies presets (`none`, `crypto`, `crypto_ids`, `full`), and exports telemetry/log CSVs. |
| **Evaluation & Visualization** | [src/metrics.py](file:///C:/Users/mishr/Desktop/minor/secure-platoon/src/metrics.py), [experiments/run_all.py](file:///C:/Users/mishr/Desktop/minor/secure-platoon/experiments/run_all.py), [experiments/plots.py](file:///C:/Users/mishr/Desktop/minor/secure-platoon/experiments/plots.py), [dashboard/app.py](file:///C:/Users/mishr/Desktop/minor/secure-platoon/dashboard/app.py) | Computes safety, stability recovery, fallback duty cycle, and detection KPIs; runs paired batch benchmarks; plots 300-dpi PNG/PDF figures; renders a 5-panel Streamlit UI. |

---

## 3. Simulation Design, Security Pipeline & Control Logic

### 3.1 Vehicle Dynamics & Dual-Mode Control (`src/platoon.py`)

The simulated platoon consists of **1 leader (`vehicle 0`)** and **5 followers (`vehicles 1..5`)**, each of length `vehicle_length = 4.5 m`, initialized at equilibrium speed `20.0 m/s` and equilibrium gap `26.0 m`.

- **Constant Time-Headway Spacing Policy:**  
  For follower $i$ at speed $v_i$, the desired inter-vehicle gap is:
  $$d_{\text{des}, i}(t) = d_0 + h \cdot v_i(t), \quad d_0 = 10.0\text{ m},\; h = 0.8\text{ s}$$
- **Leader Speed Profile:**  
  Accelerates from `20.0 m/s` to `22.0 m/s` at `t = 0.0 s`, brakes to `10.0 m/s` at `t = 25.0 s`, and brakes to a complete stop (`0.0 m/s`) at `t = 55.0 s` using proportional cruise gain `0.6`.
- **Normal Mode — CACC (`kp = 0.45`, `kd = 0.80`, `ka = 0.60`):**  
  $$u_{\text{cacc}, i} = k_p (g_i - d_{\text{des}, i}) + k_d (v_{i-1} - v_i) + k_a \, a_{\text{beacon}, i-1}$$
  where $g_i$ and $v_{i-1}$ come from the on-board forward radar and $a_{\text{beacon}, i-1}$ comes from the last accepted V2X beacon (default `0.0` until the first valid beacon arrives).
- **Fallback Mode — Radar-Only ACC (`kp = 0.30`, `kd = 0.60`):**  
  When the predecessor is marked `SUSPECT` or `UNTRUSTED`, the follower drops V2X feedforward and switches to softer local radar control:
  $$u_{\text{acc}, i} = k_{p,\text{fb}} (g_i - d_{\text{des}, i}) + k_{d,\text{fb}} (v_{i-1} - v_i)$$
- **Actuator Lag & Kinematics (`dt = 0.01 s`):**  
  Commands clamp to `[-5.0, 3.0] m/s^2`, pass through a first-order lag ($\tau = 0.25\text{ s}$, $\alpha = \min(1, \Delta t / \tau) = 0.04$), prevent negative speed (clamping $v = 0, a = 0$ at stop), and integrate position via trapezoidal rule.

### 3.2 Cryptographic Sealing, Epoch Ratchet & Verification (`src/security.py`)

Both **Follower-to-Follower CACC beacons** (`sid -> sid + 1`) and **Follower-to-Leader telemetry beacons** (`fid -> 0`) use identical sign-then-seal protection (`338 bytes` on the wire vs. `40 bytes` raw):

```mermaid
flowchart TD
    S1["Sender: Beacon (40 B struct)"] --> S2["sign_beacon: Ed25519 Signature over BEACONv1: + Beacon"]
    S2 --> S3["seal: Ephemeral X25519 ECDH with Receiver Epoch PubKey"]
    S3 --> S4["HKDF-SHA256 (salt=epoch_id) -> 32-B AES-256-GCM Key"]
    S4 --> S5["AES-256-GCM Encrypt (Beacon + Sig + Cert), 12-B Nonce, AADv1:(epoch_id, sender_id)"]
    S5 --> Wire["Wire Payload SLv1: (338 B) over 6G V2X Channel"]

    Wire --> R1{"1. sealed.epoch_id == current_epoch?"}
    R1 -->|"No"| E1["Reject: UNKNOWN_EPOCH"]
    R1 -->|"Yes"| R2{"2. X25519 + HKDF + AES-GCM Decrypt OK?"}
    R2 -->|"InvalidTag / Malformed"| E2["Reject: DECRYPT_FAIL"]
    R2 -->|"Yes"| R3{"3. beacon.sender_id == sealed.sender_id?"}
    R3 -->|"No"| E3["Reject: BAD_SIG"]
    R3 -->|"Yes"| R4{"4. 0 <= (now - timestamp) <= delta_T (0.15 s)?"}
    R4 -->|"No"| E4["Reject: STALE"]
    R4 -->|"Yes"| R5{"5. beacon.seq > last_seq[sender_id]?"}
    R5 -->|"No"| E5["Reject: REPLAY_SEQ"]
    R5 -->|"Yes"| R6{"6. CA check_cert (Not Revoked, Valid Window, CA Sig) & cert.vehicle_id == sender_id?"}
    R6 -->|"Revoked"| E6["Reject: REVOKED"]
    R6 -->|"Expired / Invalid / Mismatch"| E7["Reject: BAD_CERT"]
    R6 -->|"Yes"| R7{"7. Ed25519 Verify Beacon Signature?"}
    R7 -->|"Fail"| E8["Reject: BAD_SIG"]
    R7 -->|"Pass"| OK["Accept Beacon & Update last_seq"]
```

**Forward Privacy Boundary (`LeaderKeyManager`):** Every `epoch_length = 20 s`, each receiver (`Leader 0` and `Followers 1..5`) calls `advance_epoch()`, deriving the next X25519 private seed via one-way HKDF-SHA256 (`salt = next_epoch`) and explicitly zeroing (`0x00`) the old key byte buffer. Compromising a receiver's key in Epoch $E$ cannot recover traffic from Epochs $< E$, while active Epoch $E$ remains exposed until the next ratchet.

### 3.3 Threat Model & Sobol Attack Scheduler (`src/attacks.py`)

When attacks are enabled, `AttackScheduler` draws 10 events from a 4D scrambled Sobol sequence `(u_start, u_dur, u_target, u_type)` inside `[15.0, 70.0] s` with durations in `[2.0, 6.0] s`:

- **DoS (`dos`):** Drops all packets where `target_vehicle_id` is sender or receiver (`return None`).
- **Deception (`deception`):** Key-free tampering (`bias_accel = +2.5 m/s^2`, `bias_speed = +2.0 m/s`, `bias_position = +2.0 m`). In secured modes, flips a byte in `SLv1:` ciphertext (causing `DECRYPT_FAIL`).
- **Replay (`replay`):** Captures legitimate prior packets and re-injects an older payload (`replay_delay_s = 2.0 s`), triggering `STALE` or `REPLAY_SEQ` under security.
- **Insider (`insider`):** Compromises follower `1..n_followers-1`, falsifies kinematics (`insider_bias_accel = +2.5 m/s^2`, `insider_bias_speed = -3.0 m/s`, `insider_bias_position = +3.5 m`), and **re-signs/re-seals with valid CA credentials** for the target receiver's current epoch—passing Layer 1 completely.
- **Stolen Credential (`stolen_credential`):** Same valid-key falsification initially, until the CA revokes the stolen certificate serial after `revocation_delay_s = 1.5 s`, triggering `REVOKED` thereafter.

### 3.4 6-Rule IDS, Trust State Machine & Single-Step Loop (`src/ids.py`, `src/simulate.py`)

At every simulation step (`dt = 0.01 s`), after beacons (emitted every `0.1 s`) arrive from the channel, `RuleBasedIDS` evaluates 6 rules over `BeaconObservation` outcomes and true on-board radar gaps:

| Rule Name | Trigger Condition (`config.yaml` Defaults) | Target Threat |
| --- | --- | --- |
| `crypto_reject` | `>= 1` reject in `{BAD_SIG, BAD_CERT, REVOKED, DECRYPT_FAIL, UNKNOWN_EPOCH}` per step | External tampering / revoked credential |
| `replay` | `>= 1` reject in `{STALE, REPLAY_SEQ}` per step | Replayed / delayed beacons |
| `physical_plausibility` | Accepted beacon implied acceleration `|dv/dt| > 5.5 m/s^2` OR position jump `dx < -3.0 m` or `|dx| > max(|v_prev|, |v|)*dt_b + 3.0` | Key-holding insider / subtle falsification |
| `cross_check` | Propagated beacon gap vs. true radar gap `|reported_gap - radar_gap| > 2.0 m` | Key-holding insider position/speed spoofing |
| `silence` | Time since last accepted beacon `> 3 * 0.1 s = 0.3 s` (rate-limited once per `0.1 s`) | DoS / persistent packet drop |
| `rate_anomaly` | `> 15` arriving packets from a sender within `1.0 s` sliding window | Flooding |

Alerts feed into `TrustManager` (tracking each monitored predecessor `0..4`):

```mermaid
stateDiagram-v2
    [*] --> TRUSTED: Init (CACC active)
    TRUSTED --> SUSPECT: "2-s window count >= 2 OR severity >= 2.0"
    TRUSTED --> UNTRUSTED: "2-s window count >= 5 OR severity >= 5.0"
    SUSPECT --> UNTRUSTED: "2-s window count >= 5 OR severity >= 5.0"
    SUSPECT --> TRUSTED: "clean_recovery (no alerts for >= 3.0 s)"
    UNTRUSTED --> TRUSTED: "clean_recovery (no alerts for >= 3.0 s)"
```

Follower $i$ switches to radar-only **ACC** whenever predecessor $i-1$ is in `SUSPECT` or `UNTRUSTED` (if `fallback_on = true`) and switches back to **CACC** upon `clean_recovery`.

### 3.5 Single-Timestep Simulation Execution Sequence (`src/simulate.py`)

```mermaid
flowchart LR
    T["Step k (t = k * 0.01 s)"] --> E{"t >= next_epoch_time (every 20 s)?"}
    E -->|"Yes"| R["advance_epoch() on Leader & Followers 1..5"]
    E -->|"No"| B
    R --> B{"k % 10 == 0 (every 0.1 s)?"}
    B -->|"Yes"| TX["Sign + Seal SLv1 Beacons (F2F & Telemetry) -> V2XChannel.send()"]
    B -->|"No"| RX
    TX --> RX["V2XChannel.receive(t) -> process_beacon() + security_log"]
    RX --> IDS["RuleBasedIDS.step(t, obs, radar_gaps) -> alerts_log"]
    IDS --> TR["TrustManager.update(t, alerts) -> CACC/ACC flags + trust_log"]
    TR --> DYN["Platoon.step(t, dt, latest_beacons, use_fallback) -> State + Collisions"]
```

---

## 4. Verified Experimental Results

All metrics reported below are directly computed from actual CSV artifacts on disk in `results/`.

### 4.1 Clean Baseline Verification (`results/baseline.csv`)

With `attacks = off` (`n = 1`, `8,001` steps across `0.0–80.0 s`):
- **Collisions:** `0`
- **Gap Range:** `10.000 m` (standstill at `t = 80 s`) to `27.600 m` (cruise at `22.0 m/s`, matching `10.0 + 0.8 * 22.0 = 27.60 m`)
- **Spacing Error:** `worst_spacing_error = 1.621 m` (transient during braking), `spacing_error_rms = 0.3428 m`

![Clean Baseline Vehicle Speeds](C:/Users/mishr/.gemini/antigravity/brain/4eacefdd-3c37-43ae-abb8-018b782f4874/baseline_speed_vs_time.png)

![Clean Baseline Inter-Vehicle Gaps](C:/Users/mishr/.gemini/antigravity/brain/4eacefdd-3c37-43ae-abb8-018b782f4874/baseline_gap_vs_time.png)

---

### 4.2 Paired 20-Seed Benchmark Across Defense Configurations (`results/summary.csv`)

Generated across **20 paired seeds (`42..61`, 80 runs total)** over the 6G V2X profile with Sobol hybrid attacks (`dos`, `deception`, `replay`, `insider`) and full F2F encryption (`338 B`):

| Config | Collisions | Worst Spacing Error (m) | Min Time Headway (s) | Attack-Window Min Gap (m) | Spacing-Error RMS (m) | Time to Stability (s) | ACC Duty Cycle (%) | TPR | Mean FPR (Attacked) | Clean FP (/min) | Wire Size (B) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `none` | `0.00 ± 0.00` | `3.387 ± 0.168` | `1.183 ± 0.033` | `7.826 ± 0.530` | `0.7987 ± 0.0485` | `1.377 ± 0.589` | `0.0 %` | N/A | N/A | N/A | `40 B` |
| `crypto` | `0.00 ± 0.00` | `3.434 ± 0.368` | `1.191 ± 0.032` | `8.942 ± 0.609` | `0.6493 ± 0.0539` | `0.847 ± 0.384` | `0.0 %` | N/A | N/A | N/A | `338 B` |
| `crypto_ids` | `0.00 ± 0.00` | `3.434 ± 0.368` | `1.191 ± 0.032` | `8.942 ± 0.609` | `0.6493 ± 0.0539` | `0.847 ± 0.384` | `0.0 %` | `1.000` | `0.00216 ± 0.00028` | `0.000` | `338 B` |
| `full` | `0.00 ± 0.00` | `3.808 ± 0.276` | `1.185 ± 0.009` | `8.112 ± 0.364` | `0.9227 ± 0.1086` | `0.261 ± 0.168` | `29.5 ± 1.7 %` | `1.000` | `0.00214 ± 0.00029` | `0.000` | `338 B` |

*(Values shown as sample mean `± 95%` t-confidence interval half-width across `n = 20` seeds; Packet Delivery Ratio across channel was `0.9496–0.9497`, reflecting deterministic Sobol DoS drops plus `0.1%` 6G loss.)*

#### Paired Wilcoxon Signed-Rank Statistical Tests (`none` vs. `full`, `n = 20`)

| Metric | Median (`none`) | Median (`full`) | Wilcoxon $W$ | $p$-value | Statistical Verdict ($\alpha = 0.05$) |
| --- | ---: | ---: | ---: | ---: | --- |
| **Collisions** | `0.0000` | `0.0000` | `0.0` | `1.0000` | Not significant (0 collisions in all runs) |
| **Worst Spacing Error (m)** | `3.3081` | `3.6601` | `42.0` | `0.0172` | **Statistically significant** (`p < 0.05`) |
| **Min Time Headway (s)** | `1.2266` | `1.1896` | `95.0` | `0.7285` | Not statistically significant |
| **Attack-Window Min Gap (m)** | `7.3088` | `8.1567` | `79.0` | `0.3488` | Not statistically significant |
| **Spacing-Error RMS (m)** | `0.8061` | `0.9008` | `58.0` | `0.0826` | Not statistically significant |

#### IDS Detection Latency by Attack Type (`crypto_ids` & `full`, `n = 20`)

- **Overall Mean Latency:** `0.1064 ± 0.0050 s` (`106.4 ms`)
- **Deception:** `0.0579 ± 0.0075 s` (`57.9 ms`)
- **Replay:** `0.0570 ± 0.0093 s` (`57.0 ms`)
- **Insider:** `0.0596 ± 0.0080 s` (`59.6 ms`)
- **DoS:** `0.2512 ± 0.0161 s` (`251.2 ms`) — directly explained by Rule 5 (`silence_periods * beacon_period = 3 * 0.1 s = 0.30 s` timeout boundary, caught after packet drops exceed `0.3 s` relative to the preceding `0.1 s` beacon).

#### Generated Publication Figures (`results/figures/`)

![Collisions and Worst Spacing Error by Configuration](C:/Users/mishr/.gemini/antigravity/brain/4eacefdd-3c37-43ae-abb8-018b782f4874/collisions_and_min_gap.png)

![Spacing-Error RMS Boxplot by Configuration](C:/Users/mishr/.gemini/antigravity/brain/4eacefdd-3c37-43ae-abb8-018b782f4874/spacing_error_rms_boxplot.png)

![IDS Detection Latency by Attack Type](C:/Users/mishr/.gemini/antigravity/brain/4eacefdd-3c37-43ae-abb8-018b782f4874/detection_latency_by_attack.png)

![Communication Overhead per Beacon](C:/Users/mishr/.gemini/antigravity/brain/4eacefdd-3c37-43ae-abb8-018b782f4874/beacon_overhead.png)

#### Interpreting the `crypto` vs. `full` Trade-Off

An important empirical finding visible in the 20-seed table is why `crypto` (`RMS = 0.6493 m`, `atk_min_gap = 8.942 m`) achieves tighter tracking than `full` (`RMS = 0.9227 m`, `atk_min_gap = 8.112 m`, `worst_err = 3.808 m`), while `full` still recovers post-attack stability much faster (`0.261 s` vs `0.847 s` in `crypto` and `1.377 s` in `none`):

1. Against **external key-free deception and replay**, Layer 1 (`process_beacon`) already drops corrupted/stale packets before they reach CACC.
2. However, `RuleBasedIDS` still emits `crypto_reject` and `replay` alerts on those already-dropped packets, which drives `TrustManager` into `SUSPECT`/`UNTRUSTED` (`30.4 ± 2.7` switches per run, `29.48 ± 1.72 %` average ACC duty cycle across followers: `F1: 23.6%`, `F2: 30.5%`, `F3: 34.4%`, `F4: 34.4%`, `F5: 24.6%`).
3. Switching into softer radar-only ACC (`kp=0.30, kd=0.60`, zero `ka`) trades tighter tracking of the leader's `25 s` and `55 s` braking transients for conservative local-sensor independence. Meanwhile, against an **insider**, only Layer 2 (`cross_check` + `physical_plausibility`) detects the threat and triggers protective fallback.

---

### 4.3 Forward Privacy Epoch-Theft Verification (`results/forward_privacy.csv`)

Simulating 10 epochs (`1..10`) and compromising the receiver's private key at **Epoch 10**:

| Captured Packet Epoch | Stolen Key Epoch | Decrypted | Reject Reason | Epoch-Header Relabel Attempt OK | Recovered `seq` |
| --- | --- | --- | --- | --- | --- |
| `1..9` (all 9 past epochs) | `10` | `False` | `UNKNOWN_EPOCH` | `False` (fails AES-GCM AAD / tag check) | — |
| `10` (active epoch) | `10` | `True` | `NONE` | `True` | `10` |

This confirms the exact forward-secrecy boundary: zeroizing old private key bytes during `advance_epoch()` prevents backward decryption of past epochs even if header `epoch_id` is tampered (`AADv1:(epoch_id, sender_id)` mismatch causes AEAD rejection).

---

### 4.4 Standalone Insider Attack Walkthrough (`secured_attacked.csv` & Logs on Disk)

Inspecting the single-seed `full` insider run saved in `results/`:
- **Attack Ground Truth (`attack_log.csv`):** `10` insider attack windows (`813` packet modifications).
- **Layer 1 Security Outcome (`security_log.csv`):** `7,996` verified transmissions (`3,999` `leader_rx`, `3,997` `follower_rx`) — **all `7,996` accepted (`reject_reason = NONE`)**, demonstrating empirically that PKI signatures, certificates, freshness (`delta_T`), monotonic `seq`, and AES-GCM encryption cannot stop a valid-key insider on their own.
- **Layer 2 IDS & Trust Outcome (`alerts_log.csv`, `trust_log.csv`, `detection_table.csv`):**
  - `RuleBasedIDS` emitted **`1,412` alerts** (`1,392` `cross_check` radar mismatch alerts and `20` `physical_plausibility` kinematic jump alerts), achieving **`10/10` (`100.0%`) insider detection** with **`0.0558 s` (`55.8 ms`) mean detection latency** (`81.6 ms` max).
  - `TrustManager` executed **`50` trust transitions** and **`38` controller switches** (`CACC <-> ACC`).
- **Safety KPIs (`secured_attacked.csv`):** `0` collisions, `worst_spacing_error = 5.335 m`, `min_time_headway_s = 1.151 s`, `attack_window_min_gap_m = 7.787 m`, `spacing_error_rms = 1.106 m`.

![Insider Attack Run Vehicle Speeds](C:/Users/mishr/.gemini/antigravity/brain/4eacefdd-3c37-43ae-abb8-018b782f4874/secured_attacked_speed_vs_time.png)

![Insider Attack Run Inter-Vehicle Gaps](C:/Users/mishr/.gemini/antigravity/brain/4eacefdd-3c37-43ae-abb8-018b782f4874/secured_attacked_gap_vs_time.png)

---

### 4.5 Verification Status & Current Disk Coverage Notes

- **Automated Test Suite:** `.\venv\Scripts\pytest.exe -v` passes all **`40` unit and integration tests** (`0` failures, `0` skips).
- **Dashboard & Plotting Verification:** `dashboard/app.py` loads cleanly and `experiments/plots.py` regenerates the 4 publication figure pairs (`collisions_and_min_gap`, `spacing_error_rms_boxplot`, `detection_latency_by_attack`, `beacon_overhead`).
- **Missing Optional Batch CSVs on Disk:** While `experiments/run_all.py` includes `run_intensity_sweep()` (`bias_accel` in `[1.0, 2.5, 4.0, 6.0]`) and `run_per_attack_comparison()` (`dos`, `deception`, `replay`, `insider` isolated), `results/intensity_sweep.csv` and `results/per_attack.csv` are not currently populated on disk under the latest F2F-encrypted codebase and are therefore omitted from quantitative claims above. They can be generated via `python experiments/run_all.py --seeds 20 --only intensity` and `--only per_attack`, followed by `python experiments/plots.py`.

---

## 5. Limitations

1. **Software-Only Simulation:** Conducted entirely in Python without hardware-in-the-loop (HIL) radios, vehicular ECUs, or physical testbeds.
2. **Simplified 1D Kinematics:** Models longitudinal motion with first-order actuator lag (`tau = 0.25 s`), omitting lateral dynamics, tire slip, road grade, and radar measurement noise.
3. **Abstracted 6G Channel:** Models 6G wireless transport strictly via uniform latency (`1–5 ms`) and IID loss (`0.1%`), omitting PHY/MAC scheduling, fading, and RF contention.
4. **Hand-Tuned Rule Thresholds & Non-Selective Fallback:** IDS thresholds (`config.yaml`) are static, and triggering ACC fallback on crypto-rejected external packets incurs unnecessary tracking looseness (`29.5%` ACC duty cycle) when Layer 1 has already discarded the packet.
5. **Signcryption-Inspired Standard Primitives:** Uses composed standard primitives (`Ed25519` + `X25519` + `HKDF-SHA256` + `AES-256-GCM`) via `cryptography`, without a formal cryptographic security proof.

---

## 6. Conclusion

`secure-platoon` demonstrates an end-to-end, reproducible defense-in-depth architecture for V2X-enabled vehicle platoons:

1. **Symmetric Layer-1 Protection Eliminates External Spoofing & Replay:** Sealing both F2F CACC (`sid -> sid+1`) and telemetry (`fid -> 0`) beacons (`338 B` vs `40 B` raw) with Ed25519 certificates, strict freshness/monotonic sequence enforcement, and HKDF-ratcheted X25519/AES-256-GCM provides confidentiality, authentication, and proven epoch-bounded forward privacy (`UNKNOWN_EPOCH` and AEAD tag failure on all prior epochs `1..9`).
2. **Layer-2 Radar-Assisted IDS Closed the Insider Blind Spot:** In valid-credential insider attacks where cryptography passes 100% of packets (`7,996/7,996`), the behavioral rules (`cross_check` against on-board radar and `physical_plausibility`) detect `100%` of attack windows (`55.8 ms` mean latency in the standalone insider run; `59.6 ms` across 20 hybrid seeds) with **`0.000` clean-run false alarms/min**.
3. **Trust-Driven ACC Fallback Quantifies the Safety-vs.-Tracking Trade-Off:** Across 20 paired seeds, all four configurations maintained `0` collisions; `full` mode achieved the fastest post-attack stability recovery (`0.261 s` vs. `1.377 s` unsecured) while exposing a statistically significant `0.352 m` median worst-spacing-error penalty (`p = 0.0172`) caused by conservative switching to radar-only ACC on already-rejected external packets—identifying selective fallback (triggering ACC only on silence or accepted behavioral alerts) as the clearest engineering improvement for future work.
