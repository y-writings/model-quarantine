"""CLI: pull / check / scan / approve. JSON + verdict-specific exit codes."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from model_quarantine.api import check as api_check
from model_quarantine.cache import Allowlist
from model_quarantine.checker import check_path
from model_quarantine.config import load_settings
from model_quarantine.errors import ModelQuarantineError
from model_quarantine.hub import LiveHubClient, looks_like_repo_spec, parse_repo_rev
from model_quarantine.inventory import (
    find_model_roots,
    has_directory_symlink,
    logical_path,
    parse_hf_cache_identity,
)
from model_quarantine.models import (
    EXIT_ERROR,
    EXIT_FAIL,
    EXIT_PASS,
    EXIT_UNCHECKED,
    EXIT_WARN,
    CheckResult,
    Verdict,
    aggregate_exit_code,
)
from model_quarantine.names import CLI_NAME
from model_quarantine.place import (
    default_dest,
    find_local_snapshot,
    place_if_usable,
    quarantine_slot,
    write_meta,
)
from model_quarantine.report import print_report, prompt_review


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="JSON を標準出力へ出す")
    parser.add_argument("--offline", action="store_true", help="HF API を呼ばない")
    parser.add_argument("--repo", help="ローカル path に対応する org/name")
    parser.add_argument("--rev", help="完全なコミットハッシュ、または解決前のリビジョン")
    parser.add_argument("--base", help="compare-template 用の元モデル repo または template ファイル")
    parser.add_argument("--quarantine-dir", type=Path)
    parser.add_argument("--allowlist", type=Path)
    parser.add_argument("--no-cache", action="store_true")
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="WARN でも確認せず保留のまま終了する",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=CLI_NAME,
        description="Hugging Face モデルを使う前に形式・出どころ・template・同梱コードを検査する。",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    pull = sub.add_parser("pull", help="隔離へ取得し、検査し、使用可なら配置する")
    pull.add_argument("target", help="org/name または org/name@rev")
    pull.add_argument("--dest", type=Path, help="PASS 時の配置先")
    _add_common(pull)

    check = sub.add_parser("check", help="ローカル path または repo@rev を検査する")
    check.add_argument("target", help="path、org/name、または org/name@rev")
    _add_common(check)

    scan = sub.add_parser("scan", help="ディレクトリ以下のモデルをまとめて検査する")
    scan.add_argument("directory", type=Path)
    _add_common(scan)

    approve = sub.add_parser("approve", help="理由付きで WARN/FAIL を上書き承認する")
    approve.add_argument("path", type=Path)
    approve.add_argument("--reason", required=True, help="承認理由（必須。空文字は不可）")
    approve.add_argument("--json", action="store_true")
    approve.add_argument("--repo")
    approve.add_argument("--rev")
    approve.add_argument("--allowlist", type=Path)
    approve.add_argument("--quarantine-dir", type=Path)
    approve.add_argument("--offline", action="store_true")
    return parser


def _settings(args: argparse.Namespace):
    dest = getattr(args, "dest", None)
    return load_settings(
        quarantine_dir=getattr(args, "quarantine_dir", None),
        allowlist_path=getattr(args, "allowlist", None),
        dest_dir=dest,
    )


def _interactive(args: argparse.Namespace) -> bool:
    if getattr(args, "json", False) or getattr(args, "non_interactive", False):
        return False
    return sys.stdin.isatty() and sys.stdout.isatty()


def _emit(result: CheckResult, as_json: bool) -> None:
    if as_json:
        json.dump(result.to_dict(), sys.stdout, indent=2, ensure_ascii=False)
        sys.stdout.write("\n")
    else:
        print_report(result)


def _maybe_prompt(result: CheckResult, args: argparse.Namespace, settings) -> CheckResult:
    if result.usable or result.verdict is Verdict.PASS:
        return result
    if not _interactive(args):
        return result
    decision = prompt_review(result)
    if decision != "approve":
        return result
    sys.stdout.write("承認理由（必須）: ")
    sys.stdout.flush()
    try:
        reason = input().strip()
    except EOFError:
        reason = ""
    if not reason:
        sys.stderr.write("理由が空のため承認しない。\n")
        return result
    store = Allowlist(settings.allowlist_path)
    approval = store.record_approval(result, reason)
    result.approved = True
    result.approval = approval
    result.usable = not has_directory_symlink(logical_path(Path(result.path)))
    return result


def _resolve_local(args: argparse.Namespace, settings, hub: LiveHubClient | None) -> tuple[Path, str | None, str | None]:
    target = args.target
    repo = args.repo
    rev = args.rev
    path = logical_path(Path(target))
    if path.exists():
        inferred_repo, inferred_rev = parse_hf_cache_identity(path)
        from model_quarantine.place import read_meta

        meta = read_meta(path)
        return (
            path,
            repo or inferred_repo or meta.get("repo"),
            rev or inferred_rev or meta.get("revision"),
        )
    if looks_like_repo_spec(target):
        repo_id, spec_rev = parse_repo_rev(target)
        repo = repo or repo_id
        rev = rev or spec_rev
        if hub is not None and not args.offline:
            rev = hub.resolve_revision(repo, rev)
        local = find_local_snapshot(settings, repo, rev or "")
        if local is None:
            raise ModelQuarantineError(
                f"{repo}@{rev} のローカルコピーが無い。先に `{CLI_NAME} pull {repo}@{rev or ''}` を実行する。"
            )
        return local, repo, rev
    raise ModelQuarantineError(f"path が見つからない: {target}")


def cmd_check(args: argparse.Namespace) -> int:
    settings = _settings(args)
    hub = None if args.offline else LiveHubClient(token=settings.hf_token)
    path, repo, rev = _resolve_local(args, settings, hub)
    if hub is not None and repo and (not rev or len(rev) != 40):
        rev = hub.resolve_revision(repo, rev)
    result = check_path(
        path,
        settings=settings,
        repo=repo,
        revision=rev,
        hub=hub,
        base=args.base,
        offline=args.offline,
        use_cache=not args.no_cache,
    )
    if args.json:
        _emit(result, True)
    elif _interactive(args) and not result.usable:
        result = _maybe_prompt(result, args, settings)
        if result.approved:
            print_report(result)
    else:
        print_report(result)
    return result.exit_code()


def cmd_pull(args: argparse.Namespace) -> int:
    settings = _settings(args)
    if args.offline:
        raise ModelQuarantineError("pull は HF からの取得が必要なので --offline では実行できない")
    hub = LiveHubClient(token=settings.hf_token)
    repo, spec_rev = parse_repo_rev(args.target)
    revision = hub.resolve_revision(repo, spec_rev or args.rev)
    slot = quarantine_slot(settings, repo, revision)
    dest = args.dest or default_dest(settings, repo, revision)
    write_meta(slot, repo, revision, str(dest))
    hub.download(repo, revision, slot)
    result = check_path(
        slot,
        settings=settings,
        repo=repo,
        revision=revision,
        hub=hub,
        base=args.base,
        offline=False,
        use_cache=not args.no_cache,
    )
    result.quarantine_path = str(slot)
    if not args.json:
        result = _maybe_prompt(result, args, settings)
    placed = place_if_usable(result, slot, dest)
    if placed is not None:
        result.placed_at = str(placed)
        result.quarantine_path = None
    _emit(result, args.json)
    return result.exit_code()


def cmd_scan(args: argparse.Namespace) -> int:
    settings = _settings(args)
    hub = None if args.offline else LiveHubClient(token=settings.hf_token)
    roots = find_model_roots(args.directory)
    if not roots:
        if args.json:
            json.dump({"results": [], "verdict": "UNCHECKED"}, sys.stdout)
            sys.stdout.write("\n")
        else:
            sys.stdout.write(f"モデルが見つからない: {args.directory}\n")
        return EXIT_UNCHECKED
    results: list[CheckResult] = []
    for root in roots:
        repo, rev = parse_hf_cache_identity(root)
        if hub is not None and repo and (not rev or len(str(rev)) != 40):
            try:
                rev = hub.resolve_revision(repo, rev)
            except Exception:
                pass
        result = check_path(
            root,
            settings=settings,
            repo=args.repo or repo,
            revision=args.rev or rev,
            hub=hub,
            base=args.base,
            offline=args.offline,
            use_cache=not args.no_cache,
        )
        if not args.json:
            result = _maybe_prompt(result, args, settings)
            print_report(result)
        results.append(result)
    if args.json:
        json.dump({"results": [r.to_dict() for r in results]}, sys.stdout, indent=2, ensure_ascii=False)
        sys.stdout.write("\n")
    return aggregate_exit_code(results)


def cmd_approve(args: argparse.Namespace) -> int:
    reason = (args.reason or "").strip()
    if not reason:
        raise ModelQuarantineError("approve には空でない --reason が必要")
    settings = _settings(args)
    path = logical_path(args.path)
    if not path.exists():
        raise ModelQuarantineError(f"path が見つからない: {path}")
    hub = None if args.offline else LiveHubClient(token=settings.hf_token)
    repo = args.repo
    rev = args.rev
    inferred_repo, inferred_rev = parse_hf_cache_identity(path)
    repo = repo or inferred_repo
    rev = rev or inferred_rev
    result = check_path(
        path,
        settings=settings,
        repo=repo,
        revision=rev,
        hub=hub,
        offline=args.offline or hub is None,
        use_cache=True,
    )
    store = Allowlist(settings.allowlist_path)
    approval = store.record_approval(result, reason)
    result.approved = True
    result.approval = approval
    result.usable = not has_directory_symlink(path)
    _emit(result, args.json)
    return result.exit_code()


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "pull":
            return cmd_pull(args)
        if args.command == "check":
            return cmd_check(args)
        if args.command == "scan":
            return cmd_scan(args)
        if args.command == "approve":
            return cmd_approve(args)
        parser.error(f"unknown command {args.command}")
        return EXIT_ERROR
    except ModelQuarantineError as exc:
        sys.stderr.write(f"{CLI_NAME}: {exc}\n")
        return EXIT_ERROR
    except FileNotFoundError as exc:
        sys.stderr.write(f"{CLI_NAME}: {exc}\n")
        return EXIT_ERROR
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"{CLI_NAME}: tool error: {exc}\n")
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
