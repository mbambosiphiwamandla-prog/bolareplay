"""Command line interface for BOLAReplay.

Targets must be localhost unless --i-have-authorization is passed. This
tool is for testing systems you own or are explicitly allowed to test.
"""

import argparse
import sys
from pathlib import Path
from urllib.parse import urlparse

from .checks import run_scan
from .client import ApiClient
from .replay import run_replay
from .report import (build_report, render_json, render_markdown,
                     render_sarif, render_text)

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def target_allowed(base_url, authorization_flag):
    host = (urlparse(base_url).hostname or "").lower()
    return authorization_flag or host in LOCAL_HOSTS


def write_outputs(report, args):
    if getattr(args, "json_out", None):
        Path(args.json_out).write_text(render_json(report))
    if getattr(args, "markdown_out", None):
        Path(args.markdown_out).write_text(render_markdown(report))
    if getattr(args, "sarif_out", None):
        Path(args.sarif_out).write_text(render_sarif(report))


def add_output_flags(parser):
    parser.add_argument("--json-out", help="write a JSON report to this path")
    parser.add_argument("--markdown-out", help="write a Markdown report to this path")
    parser.add_argument("--sarif-out", help="write a SARIF report to this path")


def cmd_scan(args):
    if not target_allowed(args.base_url, args.i_have_authorization):
        print("Refusing: target is not localhost. Pass "
              "--i-have-authorization only for systems you are explicitly "
              "allowed to test.", file=sys.stderr)
        return 2
    client = ApiClient(args.base_url)
    findings, _ = run_scan(client)
    report = build_report(args.base_url, findings)
    print(render_text(report))
    write_outputs(report, args)
    return 1 if report["risk_score"] > 0 else 0


def cmd_replay(args):
    if not target_allowed(args.base_url, args.i_have_authorization):
        print("Refusing: target is not localhost. Pass "
              "--i-have-authorization only for systems you are explicitly "
              "allowed to test.", file=sys.stderr)
        return 2
    result = run_replay(args.base_url, account_count=args.accounts,
                        duration=args.duration, population=args.population)
    report = build_report(args.base_url, [], replay_result=result)
    print(result.headline())
    write_outputs(report, args)
    return 1 if result.unique_records > 0 else 0


def cmd_demo(args):
    from mockportal.server import serve_in_thread

    server, portal, url = serve_in_thread(
        parent_count=args.parents,
        secure=args.secure,
        rate_limit_per_minute=args.rate_limit,
    )
    try:
        print(f"Mock school portal running at {url} "
              f"({args.parents} synthetic parents, "
              f"secure={args.secure}, rate_limit={args.rate_limit}/min)")
        client = ApiClient(url)
        findings, _ = run_scan(client)
        result = run_replay(url, account_count=args.accounts,
                            duration=args.duration,
                            population=args.parents)
        report = build_report(url, findings, replay_result=result)
        print(render_text(report))
        write_outputs(report, args)
        return 0
    finally:
        server.shutdown()


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="bolareplay",
        description="BOLA tester with a d6-replay enumeration-flood mode. "
                    "For systems you own or are allowed to test.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="run BOLA and API-abuse checks")
    p_scan.add_argument("--base-url", required=True)
    p_scan.add_argument("--i-have-authorization", action="store_true")
    add_output_flags(p_scan)
    p_scan.set_defaults(func=cmd_scan)

    p_replay = sub.add_parser(
        "replay", help="d6-replay: measure harvest speed with fake accounts")
    p_replay.add_argument("--base-url", required=True)
    p_replay.add_argument("--accounts", type=int, default=5)
    p_replay.add_argument("--duration", type=float, default=60)
    p_replay.add_argument("--population", type=int, default=250)
    p_replay.add_argument("--i-have-authorization", action="store_true")
    add_output_flags(p_replay)
    p_replay.set_defaults(func=cmd_replay)

    p_demo = sub.add_parser(
        "demo", help="start the mock portal, scan and replay against it")
    p_demo.add_argument("--parents", type=int, default=250)
    p_demo.add_argument("--accounts", type=int, default=5)
    p_demo.add_argument("--duration", type=float, default=30)
    p_demo.add_argument("--secure", action="store_true",
                        help="run the demo against the defended portal")
    p_demo.add_argument("--rate-limit", type=int, default=0)
    add_output_flags(p_demo)
    p_demo.set_defaults(func=cmd_demo)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
