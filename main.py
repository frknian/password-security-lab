"""Command-line interface for Password Security Lab."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from attacks.dictionary import load_wordlists
from core.analyzer import PasswordAnalyzer
from core.attack_engine import AttackEngine
from core.hash_engine import HashEngine
from core.strategy_engine import StrategyEngine
from core.target_engine import TargetEngine


BASE_DIR = Path(__file__).resolve().parent


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Educational password security lab")
    sub = parser.add_subparsers(dest="command", required=True)

    hash_cmd = sub.add_parser("hash", help="Generate a hash for a lab password")
    hash_cmd.add_argument("password")
    hash_cmd.add_argument("-a", "--algorithm", default="sha256", choices=["md5", "sha1", "sha256", "bcrypt", "scrypt", "argon2"])

    analyze_cmd = sub.add_parser("analyze", help="Analyze password behavior")
    analyze_cmd.add_argument("password")
    analyze_cmd.add_argument("-w", "--wordlist", action="append", default=None)
    analyze_cmd.add_argument("--json", action="store_true")

    attack_cmd = sub.add_parser("attack", help="Run a controlled lab attack")
    attack_cmd.add_argument("target")
    attack_cmd.add_argument("-m", "--mode", default="auto", choices=["auto", "dictionary", "rule_based", "hybrid", "brute_force", "mask", "benchmark"])
    attack_cmd.add_argument("-a", "--algorithm", default=None, choices=["md5", "sha1", "sha256", "bcrypt", "scrypt", "argon2"])
    attack_cmd.add_argument("--input-type", default="auto", choices=["auto", "password", "hash"])
    attack_cmd.add_argument("-w", "--wordlist", action="append", default=None)
    attack_cmd.add_argument("--word", action="append", default=None)
    attack_cmd.add_argument("--mask", default=None)
    attack_cmd.add_argument("--hybrid-mask", default=None)
    attack_cmd.add_argument("--benchmark-mode", default="mask", choices=["dictionary", "rule_based", "hybrid", "brute_force", "mask"])
    attack_cmd.add_argument("--max-attempts", type=int, default=250_000)
    attack_cmd.add_argument("--jitter-delay", type=float, default=0.0)
    attack_cmd.add_argument("--threads", type=int, default=1)
    attack_cmd.add_argument("--rate-limit", type=float, default=0.0)
    attack_cmd.add_argument("--account-lock-after", type=int, default=0)
    attack_cmd.add_argument("--lockout-seconds", type=float, default=0.0)
    attack_cmd.add_argument("--captcha-every", type=int, default=0)
    attack_cmd.add_argument("--captcha-delay", type=float, default=0.0)
    attack_cmd.add_argument("--json", action="store_true")

    return parser


def main() -> None:
    args = build_parser().parse_args()
    default_wordlist = [str(BASE_DIR / "wordlists" / "common.txt")]

    if args.command == "hash":
        print(HashEngine.hash_password(args.password, args.algorithm))
        return

    if args.command == "analyze":
        wordlists = args.wordlist or default_wordlist
        analysis = PasswordAnalyzer().analyze(args.password, load_wordlists(wordlists)).to_dict()
        plan = StrategyEngine().select_strategy(analysis).to_dict()
        if args.json:
            print(json.dumps({"analysis": analysis, "strategy": plan}, indent=2, ensure_ascii=False))
        else:
            print(f"Pattern: {analysis['pattern']}")
            print(f"Risk: {analysis['risk']}")
            print(f"Human-like: {analysis['human_like']}")
            print(f"Strategy: {', '.join(step['mode'] for step in plan['plan'])}")
        return

    wordlists = args.wordlist or default_wordlist
    target = TargetEngine.prepare(args.target, args.input_type, args.algorithm or "sha256")
    wordlist_words = load_wordlists(wordlists)
    analysis = PasswordAnalyzer().analyze(target.plain_password, wordlist_words).to_dict() if target.plain_password else None
    config = {
        "algorithm": target.algorithm if target.algorithm != "unknown" else args.algorithm,
        "wordlists": wordlists,
        "words": args.word or [],
        "max_attempts": args.max_attempts,
        "jitter_delay": args.jitter_delay,
        "threads": args.threads,
        "rate_limit_per_second": args.rate_limit,
        "account_lock_after": args.account_lock_after,
        "lockout_seconds": args.lockout_seconds,
        "captcha_every": args.captcha_every,
        "captcha_delay": args.captcha_delay,
    }
    if args.mask:
        config["mask"] = args.mask
    if args.hybrid_mask:
        config["hybrid_mask"] = args.hybrid_mask
    if args.benchmark_mode:
        config["benchmark_mode"] = args.benchmark_mode
    engine = AttackEngine(report_dir=BASE_DIR / "reports")
    if args.mode == "auto":
        result = engine.run_strategy(target.target_hash, analysis, config)
    else:
        result = engine.run_attack(args.mode, target.target_hash, config, analysis=analysis)

    if args.json:
        print(json.dumps({"target": target.to_dict(), "analysis": analysis, "result": result.to_dict()}, indent=2, ensure_ascii=False))
    else:
        if analysis:
            print(f"Pattern: {analysis['pattern']} | Risk: {analysis['risk']}")
        print(f"Found: {result.found}")
        print(f"Password: {result.password or '-'}")
        print(f"Attack: {result.attack_type}")
        print(f"Algorithm: {result.algorithm}")
        print(f"Attempts: {result.attempts}")
        print(f"Time: {result.elapsed_seconds:.4f}s")
        print(f"Speed: {result.speed_per_second:.2f}/s")
        print(f"Analyzer: {result.analysis['verdict']} | Risk: {result.analysis['risk']}")
        print(f"Pattern: {result.analysis['pattern']}")


if __name__ == "__main__":
    main()
