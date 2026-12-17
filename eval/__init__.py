"""Phase 0 — ground-truth lab + eval harness for the autonomous engine.

This package is the scoreboard every later phase is measured against. It is
*not* part of the product runtime; nothing in ``recon/`` imports it. It points
the real :class:`recon.autonomous_coordinator.AutonomousCoordinator` at a
docker-compose lab of known-vulnerable targets, scores what it finds against a
hand-curated ground-truth bug list (mapped to WSTG + CWE), and writes a
scorecard plus a diff against the previous run — the regression gate.

North-star metric: on the fixed lab, ``proven ÷ planted`` climbs and the
false-positive rate trends to zero, re-measured on every change.
"""
