"""Phase 0 eval harness — point the real engine at the lab and print a scorecard.

    python -m eval.harness                 # up the lab, assess all targets, score
    python -m eval.harness --targets vampi,juice-shop
    python -m eval.harness --no-up         # lab already running
    python -m eval.harness --dry-run       # validate compose + ground truth only
    python -m eval.harness --down          # tear the lab down and exit

It runs against an ISOLATED sqlite database (eval/.state/eval.db) so it never
touches the product's reconmaster.db, writes a timestamped scorecard under
eval/scorecards/, updates eval/scorecards/latest.json, and diffs against the
previous latest — the regression gate.

No model is required to produce a scorecard: with no AI key the engine runs its
deterministic surface and scores whatever that reaches (the honest baseline).
Wire a key via RECON_EVAL_AI_KEY (+ _PROVIDER/_MODEL/_BASE_URL) to let the
reasoning loop run — that is Phase 1, where the numbers start to climb.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
STATE_DIR = HERE / ".state"
SCORECARD_DIR = HERE / "scorecards"
DEFAULT_DB = STATE_DIR / "eval.db"

# eval/ imports as a sibling of recon/ — make sure the repo root is importable
# whether this is launched as `-m eval.harness` or as a plain script.
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from eval import lab, scorer  # noqa: E402  (after sys.path fix)


def _log(msg: str = "") -> None:
    print(msg, flush=True)


def _load_ground_truth(target: dict) -> dict:
    return json.loads((HERE / target["ground_truth"]).read_text(encoding="utf-8"))


def _resolve_ai_config() -> dict:
    """Resolve the reasoning model config, without the key passing through logs.

    If RECON_EVAL_AI_KEY is set we use it directly. Otherwise we shell out to
    eval/_resolve_ai.py in a subprocess bound to the DEFAULT database, so it can
    read the key the user configured in the app while THIS process stays bound to
    the isolated eval DB. The key stays in memory and is never printed.
    """
    if os.environ.get("RECON_EVAL_AI_KEY"):
        return {
            "provider": os.environ.get("RECON_EVAL_AI_PROVIDER") or "deepseek",
            "model": os.environ.get("RECON_EVAL_AI_MODEL") or "",
            "base_url": os.environ.get("RECON_EVAL_AI_BASE_URL") or None,
            "key": os.environ["RECON_EVAL_AI_KEY"], "has_key": True, "source": "env",
        }
    env = {k: v for k, v in os.environ.items() if k != "RECONMASTER_DB"}
    try:
        proc = subprocess.run([sys.executable, str(HERE / "_resolve_ai.py")],
                              capture_output=True, text=True, timeout=30,
                              env=env, cwd=str(REPO_ROOT))
        lines = [ln for ln in (proc.stdout or "").splitlines() if ln.strip().startswith("{")]
        if not lines:
            return {"has_key": False, "source": "app-settings",
                    "error": (proc.stderr or "no config returned")[:200]}
        cfg = json.loads(lines[-1])
        cfg["source"] = "app-settings"
        return cfg
    except Exception as exc:  # noqa: BLE001
        return {"has_key": False, "source": "app-settings", "error": str(exc)[:200]}


def _engine_options(profile: str, ai_cfg: dict) -> dict:
    """Engine kwargs the coordinator spreads into AutonomousEngine.

    Only valid AutonomousEngine kwargs belong here (the coordinator passes
    project_id/scan_id/reconcile_findings itself). allow_private=True is
    mandatory — the lab lives on loopback.
    """
    opts: dict = {
        "profile": profile,
        "allow_private": True,
        "require_approval": False,
        "verify_ssl": False,
    }
    if ai_cfg.get("has_key") and ai_cfg.get("key"):
        opts["ai_key"] = ai_cfg["key"]
        if ai_cfg.get("provider"):
            opts["ai_provider"] = ai_cfg["provider"]
        if ai_cfg.get("model"):
            opts["ai_model"] = ai_cfg["model"]
        if ai_cfg.get("base_url"):
            opts["ai_base_url"] = ai_cfg["base_url"]
    return opts


def _assess_one(target: dict, *, profile: str, budget: int, ai_cfg: dict) -> list[dict]:
    """Run the real coordinator against one target; return its findings.

    Imports of recon.* happen lazily, AFTER RECONMASTER_DB is set, so the engine
    persists into the isolated eval DB.
    """
    from recon import store, findings_store  # noqa: E402
    from recon.autonomous_coordinator import AutonomousCoordinator  # noqa: E402
    from recon.utils import parse_targets  # noqa: E402

    store.init_db()
    findings_store.init_db()

    parsed = parse_targets(target["base_url"], allow_private=True, resolve=False)
    targets = parsed.get("targets") or []
    if not targets:
        raise RuntimeError(f"could not parse target url {target['base_url']}: "
                           f"{parsed.get('errors')}")

    project = store.create_project(f"eval:{target['name']}")
    scan_id = store.create_scan(project["id"], target["base_url"],
                                "autonomous", f"autonomous:{profile}")

    deadline = time.monotonic() + max(30, int(budget))
    engine_options = _engine_options(profile, ai_cfg)
    # Seed authenticated test identities (if the target declares them) so the
    # engine's scope carries them and the reasoning loop can authenticate.
    if target.get("test_identities"):
        engine_options["test_identities"] = target["test_identities"]
    coord = AutonomousCoordinator(
        targets, scan_id=scan_id, project_id=project["id"],
        engine_options=engine_options,
    )
    results = coord.run(cancel=lambda: time.monotonic() > deadline)
    assessment = (results or {}).get("assessment") or {}
    return assessment.get("findings") or []


def _print_scorecard(card: dict, diff: dict) -> None:
    s = card["summary"]
    ns = s["north_star"]
    _log()
    _log("=" * 72)
    _log(f"  RECONMASTER EVAL SCORECARD   {card['generated']}")
    _log("=" * 72)
    hdr = f"  {'target':<12} {'surf':<8} {'planted':>7} {'found':>6} {'proven':>7} {'missed':>7} {'FP':>4}"
    _log(hdr)
    _log("  " + "-" * 68)
    for name, t in card["targets"].items():
        if t.get("error"):
            _log(f"  {name:<12} {'-':<8} {'ERROR: ' + str(t['error'])[:44]}")
            continue
        _log(f"  {name:<12} {str(t.get('surface') or '-'):<8} "
             f"{t['planted']:>7} {t['found']:>6} {t['proven']:>7} "
             f"{t['missed']:>7} {t['false_positives']:>4}")
    _log("  " + "-" * 68)
    _log(f"  {'TOTAL':<12} {'':<8} {s['planted']:>7} {s['found']:>6} "
         f"{s['proven']:>7} {s['missed']:>7} {s['false_positives']:>4}")
    _log()
    _log(f"  NORTH STAR   proven/planted = {ns['proven_ratio']:.3f}"
         f"   (reachable: {ns['reachable_proven_ratio']:.3f})"
         f"   FP rate = {ns['fp_rate']:.3f}")
    if s.get("targets_errored"):
        _log(f"  targets errored: {', '.join(s['targets_errored'])}")
    _log()

    # regression diff
    if diff.get("baseline"):
        _log("  DIFF: baseline run — no previous scorecard to compare against.")
    else:
        imp, reg = diff.get("improvements", []), diff.get("regressions", [])
        _log(f"  DIFF vs previous: {len(imp)} improvement(s), {len(reg)} regression(s)")
        for r in imp:
            _log(f"    + {r['target']}/{r['bug']}: {r['from']} -> {r['to']}")
        for r in reg:
            _log(f"    ! {r['target']}/{r['bug']}: {r['from']} -> {r['to']}")
        md = diff.get("metric_delta", {})
        for k, v in md.items():
            arrow = "=" if v["delta"] == 0 else ("up" if v["delta"] > 0 else "down")
            _log(f"    metric {k}: {v['from']} -> {v['to']} ({arrow} {v['delta']:+})")
    _log("=" * 72)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ReconMaster Phase 0 eval harness")
    ap.add_argument("--targets", help="comma-separated subset (default: all)")
    ap.add_argument("--no-up", action="store_true", help="assume the lab is already running")
    ap.add_argument("--down", action="store_true", help="tear the lab down and exit")
    ap.add_argument("--dry-run", action="store_true",
                    help="validate compose + ground truth, do not run the engine")
    ap.add_argument("--profile", default="active_controlled",
                    help="engine execution profile (default: active_controlled)")
    ap.add_argument("--budget", type=int, default=300,
                    help="per-target wall-clock budget in seconds (default: 300)")
    ap.add_argument("--skip-docker-tools", action="store_true",
                    help="skip container-backed enrichment for a focused hosted-target run")
    ap.add_argument("--db", default=str(DEFAULT_DB), help="isolated eval sqlite DB path")
    args = ap.parse_args(argv)

    STATE_DIR.mkdir(exist_ok=True)
    SCORECARD_DIR.mkdir(exist_ok=True)

    if args.down:
        _log("Tearing down the eval lab...")
        proc = lab.down()
        _log(proc.stdout + proc.stderr)
        return proc.returncode

    all_targets = lab.load_targets()
    if args.targets:
        want = {n.strip() for n in args.targets.split(",") if n.strip()}
        targets = [t for t in all_targets if t["name"] in want]
        missing = want - {t["name"] for t in targets}
        if missing:
            _log(f"unknown target(s): {', '.join(sorted(missing))}")
            return 2
    else:
        targets = all_targets

    # Ground-truth files must parse (fail fast, before touching Docker).
    gt = {}
    for t in targets:
        gt[t["name"]] = _load_ground_truth(t)

    ok, detail = lab.config_ok()
    _log(f"compose config: {'OK' if ok else 'INVALID'}")
    if not ok:
        _log(detail)
        return 2

    if args.dry_run:
        _log("dry-run: compose valid; ground truth parsed for "
             f"{', '.join(t['name'] for t in targets)}")
        total = sum(len(g.get('bugs', [])) for g in gt.values())
        _log(f"dry-run: {total} planted bug(s) across {len(targets)} target(s). "
             "No engine run.")
        return 0

    # Resolve the model config BEFORE isolating the DB (the resolver subprocess
    # reads the app's real settings DB; the key never passes through this log).
    ai_cfg = _resolve_ai_config()
    if ai_cfg.get("has_key"):
        _log(f"model: {ai_cfg.get('provider')}/{ai_cfg.get('model') or '(provider default)'} "
             f"(key from {ai_cfg.get('source')})")
    else:
        note = f" (resolve note: {ai_cfg['error']})" if ai_cfg.get("error") else ""
        _log(f"model: none — deterministic baseline{note}")

    # Isolate the DB BEFORE any recon.* import so store binds to it.
    os.environ["RECONMASTER_DB"] = str(Path(args.db).resolve())
    if args.skip_docker_tools:
        os.environ["RECON_DISABLE_DOCKER_TOOLS"] = "1"
    _log(f"eval DB: {os.environ['RECONMASTER_DB']}")

    # Hosted targets (e.g. a Vercel deployment) run on an external origin with no
    # docker 'service'; only the docker-backed targets need the toolbox up.
    docker_targets = [t for t in targets if not t.get("hosted") and t.get("service")]
    if docker_targets and not lab.docker_available():
        _log("Docker is not available; cannot run against the docker lab targets.")
        return 3

    if docker_targets and not args.no_up:
        _log("Bringing the lab up (docker compose up -d; first run pulls images)...")
        proc = lab.up([t["service"] for t in docker_targets])
        if proc.returncode != 0:
            _log("docker compose up failed:")
            _log(proc.stderr or proc.stdout)
            return 3

    # Wait for readiness, then assess.
    target_scores: list[dict] = []
    for t in targets:
        _log(f"\n>>> {t['name']} ({t['base_url']})")
        authority = t["base_url"]
        if not lab.wait_ready(t, log=_log):
            target_scores.append({**scorer.score_target(t["name"], gt[t["name"]], [], authority=authority),
                                  "error": "target never became ready"})
            continue
        try:
            findings = _assess_one(t, profile=args.profile, budget=args.budget, ai_cfg=ai_cfg)
            _log(f"  engine returned {len(findings)} finding(s); scoring...")
            score = scorer.score_target(t["name"], gt[t["name"]], findings, authority=authority)
            if score.get("off_target"):
                _log(f"  note: {score['off_target']} off-target finding(s) excluded "
                     f"(authority != {scorer._authority_norm(authority)})")
            target_scores.append(score)
        except Exception as exc:  # noqa: BLE001 - one target failing must not sink the run
            _log(f"  ERROR assessing {t['name']}: {exc}")
            target_scores.append({**scorer.score_target(t["name"], gt[t["name"]], [], authority=authority),
                                  "error": str(exc)[:200]})

    # Build, diff, persist, print.
    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    meta = {"profile": args.profile, "budget_s": args.budget,
            "docker_tools": "disabled" if args.skip_docker_tools else "available",
            "ai_model": (f"{ai_cfg.get('provider')}/{ai_cfg.get('model')}"
                         if ai_cfg.get("has_key") else "(none — deterministic baseline)"),
            "ai_source": ai_cfg.get("source")}
    card = scorer.build_scorecard(target_scores, generated=generated, meta=meta)

    latest_path = SCORECARD_DIR / "latest.json"
    previous = None
    if latest_path.exists():
        try:
            previous = json.loads(latest_path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            previous = None
    diff = scorer.diff_scorecards(previous, card)
    card["diff"] = diff

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    (SCORECARD_DIR / f"scorecard-{stamp}.json").write_text(
        json.dumps(card, indent=2, default=str), encoding="utf-8")
    latest_path.write_text(json.dumps(card, indent=2, default=str), encoding="utf-8")

    _print_scorecard(card, diff)
    _log(f"\nwrote {SCORECARD_DIR / f'scorecard-{stamp}.json'}")
    _log(f"updated {latest_path}")

    # A regression (a bug that was proven/found and now isn't, or new FPs) is a
    # non-zero exit so CI / a pre-commit gate can fail on it.
    return 1 if (not diff.get("baseline") and diff.get("regressions")) else 0


if __name__ == "__main__":
    raise SystemExit(main())
