"""CLI: pull and approve. JSON plus verdict exit codes."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from model_quarantine.config import load_settings
from model_quarantine.errors import ModelQuarantineError
from model_quarantine.hub import LiveHubClient
from model_quarantine.models import EXIT_ERROR, EXIT_UNCHECKED
from model_quarantine.names import CLI_NAME
from model_quarantine.pipeline import approve, pull
from model_quarantine.report import print_report


def make_hub(token: str | None) -> LiveHubClient:
    return LiveHubClient(token=token)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=CLI_NAME,
        description="Hugging Face モデルを固定リビジョンで取得し、隔離して検査する。",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    pull_p = sub.add_parser("pull", help="固定リビジョンを隔離へ取得して検査する")
    pull_p.add_argument("target", help="org/name または org/name@<40-char sha>")
    pull_p.add_argument("--dest", type=Path, required=True, help="PASS 時の配置先")
    pull_p.add_argument("--json", action="store_true")
    pull_p.add_argument("--quarantine-dir", type=Path)

    approve_p = sub.add_parser("approve", help="理由付きで WARN を承認し、配置する")
    approve_p.add_argument("quarantine_id")
    approve_p.add_argument("--reason", required=True, help="承認理由（必須）")
    approve_p.add_argument("--json", action="store_true")
    approve_p.add_argument("--quarantine-dir", type=Path)
    return parser


def _emit(result, as_json: bool) -> None:
    if as_json:
        json.dump(result.to_dict(), sys.stdout, indent=2, ensure_ascii=False)
        sys.stdout.write("\n")
    else:
        print_report(result)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    settings = load_settings(quarantine_dir=args.quarantine_dir)
    try:
        if args.command == "pull":
            result = pull(
                args.target,
                dest=args.dest,
                settings=settings,
                hub=make_hub(settings.hf_token),
            )
            _emit(result, args.json)
            return result.exit_code()
        if args.command == "approve":
            result = approve(args.quarantine_id, reason=args.reason, settings=settings)
            _emit(result, args.json)
            return result.exit_code()
        parser.error(f"unknown command {args.command}")
        return EXIT_ERROR
    except ModelQuarantineError as exc:
        message = str(exc)
        sys.stderr.write(f"{CLI_NAME}: {message}\n")
        if "not found" in message:
            return EXIT_UNCHECKED
        return EXIT_ERROR
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"{CLI_NAME}: tool error: {exc}\n")
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
