# CONTEXT (read this first, every session)
Project: secure-platoon. A Python simulation of a secure vehicle platoon: RSU/CA-based authentication, replay protection, epoch key ratchet, rule-based IDS, ACC fallback, Streamlit dashboard. Goal: a research paper plus a resume-worthy repo.

## Hard rules
- Fixed beacon schema: sender_id, seq, timestamp, position, speed, accel. Never rename or add fields without asking me.
- All randomness comes from a seeded numpy Generator passed explicitly. No hidden global randomness.
- Free open-source libs only: numpy, scipy, pandas, matplotlib, cryptography, pyyaml, streamlit, pytest.
- Python 3.11+, type hints and docstrings on everything, no giant functions.
- Read existing files before editing. Never rewrite or refactor working code or files I didn't mention. Make minimal changes. Show only the changes.
- Never fake results or speedups. If something can't be done honestly, say so.
- Crypto is "inspired by" a signcryption scheme but built from standard primitives. Never claim otherwise in code comments or docs.

## Closing ritual (do this at the end of EVERY step)
1. Run pytest and the step's acceptance command. Show the real output. If anything fails, fix it before continuing.
2. Update PROGRESS.md (append a new entry, never delete old ones): step id, status (DONE or PARTIAL), what was built, files touched, how to run it, known bugs, next step.
3. Do NOT run git commit. Tell me the exact command, e.g.: git add -A && git commit -m "step 3b: encryption and ratchet" && git tag step-3b
