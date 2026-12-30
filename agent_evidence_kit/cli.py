"""Unified CLI (`aek` / `agent-evidence-kit`) for offline evidence, claim ledger, and native hooks."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .audit import (
    AUDIT_CLASSES,
    AUDIT_TIERS,
    AUDIT_VERDICTS,
    DEFAULT_ARCHIVE_REL,
    DEFAULT_AUDITS_REL,
    DEFAULT_ORACLE_TIMEOUT_S,
    archive_audits,
    check_audits,
    format_audit_report,
    prune_legacy_audits,
    record_audit,
    remove_audit,
)
from .hooks import DEFAULT_BRIEF_MAX_CHARS, build_brief, handle_hook_envelope
from .ledger import (
    DEFAULT_SCOPE,
    INVARIANT_AUTHORITIES,
    INVARIANT_KINDS,
    SCOPES,
    SOURCES,
    STALE_CACHE_SOURCE,
    SYNTHETIC_SOURCE,
    TIERS,
    add_entry,
    add_invariant,
    format_rollover_index,
    list_invariants,
    load_ledger,
    refute_entry,
    remove_invariant,
    resolve_default_ledger_path,
)
from .contradiction import (
    VALID_STATUSES as CONTRADICTION_STATUSES,
    add_contradiction,
    format_contradictions_summary,
    list_contradictions,
    resolve_contradiction,
)
from .defer import (
    add_deferred,
    format_deferred_summary,
    list_deferred,
    run_due,
)
from .notice import (
    DEFAULT_NOTICES_PATH,
    DEFAULT_TTL_HOURS,
    VALID_AUTHORITIES,
    VALID_TAGS,
    format_notices_markdown,
    list_notices,
    post_notice,
)
from .oracles import capture_command, check_diff_guard, evaluate_assertions
from .receipts import build_in_toto_statement, build_sarif_report
from .schema import validate_file


def _split_csv(items: list[str] | None) -> list[str]:
    out: list[str] = []
    for item in items or []:
        for part in str(item).split(","):
            if part.strip():
                out.append(part.strip())
    return out


def _cmd_record(args: argparse.Namespace) -> int:
    rec = record_audit(
        args.name,
        _split_csv(args.inputs),
        root=args.root,
        audits_path=args.file,
        tier=args.tier,
        audit_class=args.audit_class,
        verdict=args.verdict,
        excludes=_split_csv(args.exclude),
        note=args.note,
        anchor=args.anchor,
        oracle_cmd=args.oracle_cmd or args.run_oracle or "",
        run_oracle=bool(args.oracle_cmd or args.run_oracle),
        oracle_timeout_s=args.oracle_timeout,
        coverage=args.coverage,
        council_receipt=args.council_receipt or "",
        skip_ledger=args.skip_ledger,
        snapshot_ts=args.snapshot_ts or "",
        max_input_age_hours=args.max_input_age_hours,
        require_oracle=not args.allow_unverified,
    )
    if args.json:
        print(json.dumps(rec, indent=2, ensure_ascii=False))
    else:
        extra = f" [downgraded: {rec['unverified_reason']}]" if rec.get("unverified_reason") else ""
        print(
            f"Recorded T{rec['tier']} audit `{rec['name']}` ({rec['verdict']}, "
            f"{len(rec['files'])} files, id={rec['receipt_id']}){extra}"
        )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    raw_names = getattr(args, "name", None)
    names = _split_csv(raw_names) if isinstance(raw_names, list) else ([raw_names] if raw_names else None)
    results = check_audits(
        root=args.root,
        audits_path=args.file,
        names=names or None,
        active_only=bool(getattr(args, "active_only", False)),
        fast_hook=False,
        max_input_age_hours=getattr(args, "max_input_age_hours", None),
    )
    all_ok = bool(results) and all(
        r["status"] == "FRESH" and r["verdict"] == "PASS" and r.get("oracle_verified") and not r.get("issues")
        for r in results
    )
    # Surface pending/failed deferred checks alongside audit receipts.
    deferred_records = list_deferred(root=args.root)
    deferred_summary = format_deferred_summary(deferred_records)
    deferred_fail = any(r.get("status") == "fail" for r in deferred_records)
    # Surface unresolved contradictions after the deferred lines.
    open_contradictions = list_contradictions(root=args.root, status="open")
    contradiction_summary = format_contradictions_summary(open_contradictions)
    if args.json:
        payload = {"audits": results, "deferred": deferred_records, "contradictions": open_contradictions}
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(format_audit_report(results))
        if deferred_summary:
            print(deferred_summary)
        if contradiction_summary:
            print(contradiction_summary)
    if getattr(args, "strict", False) and not all_ok:
        return 1
    if deferred_fail and getattr(args, "strict", False):
        return 1
    return 0


def _cmd_remove(args: argparse.Namespace) -> int:
    if not remove_audit(args.name, root=args.root, audits_path=args.file, reason=args.reason or ""):
        print(f"Audit `{args.name}` not found.", file=sys.stderr)
        return 1
    print(f"Removed audit `{args.name}` (tombstone recorded).")
    return 0


def _cmd_prune_legacy(args: argparse.Namespace) -> int:
    pruned = prune_legacy_audits(
        root=args.root,
        audits_path=args.file,
        reason=args.reason or "archived legacy pre-v1.11 receipt",
        dry_run=args.dry_run,
    )
    if args.json:
        print(json.dumps({"dry_run": args.dry_run, "pruned": pruned}, indent=2, ensure_ascii=False))
    elif not pruned:
        print("No LEGACY receipts found.")
    else:
        verb = "Would archive" if args.dry_run else "Archived"
        print(f"{verb} {len(pruned)} LEGACY receipt(s) into tombstones: {', '.join(pruned[:10])}" + ("..." if len(pruned) > 10 else ""))
    return 0


def _cmd_archive(args: argparse.Namespace) -> int:
    res = archive_audits(
        root=args.root,
        audits_path=args.file,
        archive_path=args.to,
        stale=bool(args.stale),
        legacy=bool(args.legacy),
        reason=args.reason or "",
        dry_run=bool(args.dry_run),
    )
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif not res["archived_names"]:
        print(f"No matching {'/'.join(res['statuses'])} receipts to archive.")
    else:
        verb = "Would archive" if res["dry_run"] else "Archived"
        names = res["archived_names"]
        print(
            f"{verb} {res['count']} receipt(s) to {res['archive_path']}: "
            + ", ".join(names[:10])
            + ("..." if len(names) > 10 else "")
        )
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    results = check_audits(
        root=args.root,
        audits_path=args.file,
        fast_hook=False,
        max_input_age_hours=args.max_input_age_hours,
    )
    if args.format == "sarif":
        doc = build_sarif_report(results)
    else:
        doc = build_in_toto_statement(results, root=args.root, git_commit=args.git_commit or "")
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    if args.out and args.out != "-":
        out_p = os.path.abspath(os.path.expanduser(args.out))
        os.makedirs(os.path.dirname(out_p), exist_ok=True)
        with open(out_p, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"Wrote {args.format} report ({len(results)} audits) to {out_p}")
    else:
        sys.stdout.write(text)
    return 0


def _cmd_ledger(args: argparse.Namespace) -> int:
    target = resolve_default_ledger_path(os.getcwd(), args.file)
    act = args.ledger_cmd
    if act == "add":
        deps = _split_csv([args.depends_on]) if args.depends_on else []
        entry, invalidated = add_entry(
            target,
            claim=args.claim,
            tier=args.tier,
            evidence=args.evidence or "",
            depends_on=deps,
            refuted=args.refuted,
            reason=args.reason or "",
            oracle_hash=args.oracle_hash or "",
            entry_id=args.id,
            source=args.source,
            scope=args.scope,
            strict_blind=args.strict_blind,
        )
        if args.json:
            print(json.dumps({"entry": entry, "invalidated": invalidated}, indent=2, ensure_ascii=False))
        else:
            tag = "REFUTED" if entry["status"] == "REFUTED" else entry["tier"]
            badge = (
                " [SYNTHETIC · NOT EVIDENCE]"
                if entry.get("source") == SYNTHETIC_SOURCE
                else (" [STALE-CACHE]" if entry.get("source") == STALE_CACHE_SOURCE else "")
            )
            print(f"[{tag}]{badge} {entry['id']}: {entry['claim']}")
        return 0
    if act == "refute":
        entry, invalidated = refute_entry(
            target,
            entry_id=args.id,
            reason=args.reason,
            evidence=args.evidence or "",
            oracle_hash=args.oracle_hash or "",
            source=args.source,
        )
        if args.json:
            print(json.dumps({"entry": entry, "invalidated": invalidated}, indent=2, ensure_ascii=False))
        else:
            print(f"[REFUTED] {entry['id']}: {entry['claim']}")
        return 0
    if act == "index":
        sys.stdout.write(format_rollover_index(target, max_facts=args.max_facts, scope=args.scope))
        return 0
    if act == "show":
        data = load_ledger(target)
        print(json.dumps(data, indent=2, ensure_ascii=False))
        return 0
    raise ValueError(f"Unknown ledger subcommand: {act}")


def _cmd_pin(args: argparse.Namespace) -> int:
    target = resolve_default_ledger_path(os.getcwd(), args.file)
    act = args.pin_cmd
    if act == "add":
        rec = add_invariant(
            target,
            kind=args.kind,
            rule=args.rule,
            scope=args.scope,
            authority=args.authority,
            reason=args.reason or "",
            invariant_id=args.id,
        )
        if args.json:
            print(json.dumps(rec, indent=2, ensure_ascii=False))
        else:
            print(f"[{rec['kind']}:{rec['authority']}] {rec['id']}: {rec['rule']}")
        return 0
    if act == "list":
        invs = list_invariants(target, active_only=not args.all, scope=args.scope, kind=args.kind)
        if args.json:
            print(json.dumps(invs, indent=2, ensure_ascii=False))
        elif not invs:
            print(f"No pinned invariants in {target}.")
        else:
            for inv in invs:
                print(f"- {inv['id']} [{inv['kind']}:{inv['authority']}]: {inv['rule']}")
        return 0
    if act == "remove":
        ok = remove_invariant(target, invariant_id=args.id, disable_only=args.disable)
        if not ok:
            print(f"Invariant `{args.id}` not found.", file=sys.stderr)
            return 1
        print(f"{'Disabled' if args.disable else 'Removed'} invariant `{args.id}`.")
        return 0
    raise ValueError(f"Unknown pin subcommand: {act}")


def _cmd_notice(args: argparse.Namespace) -> int:
    act = args.notice_cmd
    if act == "post":
        rec = post_notice(
            args.message,
            path=args.file,
            tag=args.tag,
            authority=args.authority,
            namespace=args.namespace,
            ttl_hours=args.ttl_hours,
            source=args.source or "",
            ref=args.ref or "",
        )
        if args.json:
            print(json.dumps(rec, indent=2, ensure_ascii=False))
        else:
            badge = "UNTRUSTED-PEER" if rec["authority"] == "agent" else "human"
            print(f"[{rec['tag'].upper()}:{badge}] [{rec['namespace']}] {rec['id']}: {rec['message']}")
        return 0
    if act == "list":
        if args.json:
            print(
                json.dumps(
                    list_notices(args.file, limit=args.limit, tag=args.tag, namespace=args.namespace, include_expired=args.include_expired),
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            md = format_notices_markdown(args.file, limit=args.limit, tag=args.tag, namespace=args.namespace)
            sys.stdout.write(md if md else f"No active notices in {args.file}.\n")
        return 0
    raise ValueError(f"Unknown notice subcommand: {act}")


def _cmd_brief(args: argparse.Namespace) -> int:
    out = build_brief(
        args.cwd,
        ledger_path=args.ledger,
        audits_path=args.audits,
        notices_path=args.notices,
        scope=args.scope,
        max_chars=args.max_chars,
    )
    if out:
        print(out)
    return 0


def _cmd_hook(args: argparse.Namespace) -> int:
    raw = "" if sys.stdin.isatty() else sys.stdin.read()
    envelope: dict[str, object] = {}
    if raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                envelope = parsed
        except json.JSONDecodeError:
            envelope = {}
    if args.event:
        envelope["event"] = args.event
    if args.cwd:
        envelope["cwd"] = args.cwd
    resp, rc = handle_hook_envelope(
        envelope,
        strict_stop=args.strict_stop,
        ledger_path=args.ledger,
        audits_path=args.audits,
        notices_path=args.notices,
    )
    if args.format == "plain":
        if resp.get("text"):
            print(resp["text"])
    elif args.format == "claude":
        if resp.get("text"):
            print(json.dumps({
                "hookSpecificOutput": {
                    "hookEventName": resp["event"],
                    "additionalContext": resp["text"],
                }
            }, ensure_ascii=False))
    else:
        print(json.dumps(resp, ensure_ascii=False))
    return rc


def _cmd_validate(args: argparse.Namespace) -> int:
    ok, errs = validate_file(args.path, kind=args.kind)
    if args.json:
        print(json.dumps({"ok": ok, "path": args.path, "errors": errs}, indent=2, ensure_ascii=False))
    elif ok:
        print(f"OK: {args.path}")
    else:
        for e in errs:
            print(f"FAIL: {e}", file=sys.stderr)
    return 0 if ok else 1


def _cmd_assert(args: argparse.Namespace) -> int:
    res = evaluate_assertions(
        args.metrics,
        args.assertion or [],
        require_files=args.require_file or [],
        cwd=args.cwd,
    )
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        failed = [c for c in res["checks"] if not c["passed"]]
        missing = [f for f in res["required_files"] if not f["passed"]]
        print(
            f"aek assert: {res['verdict']} "
            f"(checks={len(res['checks']) - len(failed)}/{len(res['checks'])}, "
            f"files={len(res['required_files']) - len(missing)}/{len(res['required_files'])})"
        )
        for err in res["errors"]:
            print(f"  ERROR: {err}", file=sys.stderr)
        for c in failed:
            print(f"  FAIL check: {c['expr']} (actual={c.get('actual')!r} reason={c.get('reason','')})", file=sys.stderr)
        for f in missing:
            print(f"  FAIL file: {f['path']} (exists={f['exists']} bytes={f['bytes']})", file=sys.stderr)
    return 0 if res["verdict"] == "PASS" else 1


def _cmd_capture(args: argparse.Namespace) -> int:
    res = capture_command(
        args.command,
        args.out,
        cwd=args.cwd,
        timeout_s=args.timeout,
        allow_prefixes=args.allow_prefix or [],
    )
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(
            f"aek capture: {res['verdict']} "
            f"(exit={res.get('exit_code')} blocked={res.get('blocked')} out={res['out_path']})"
        )
        if res.get("reason"):
            print(f"  REASON: {res['reason']}", file=sys.stderr)
    return 0 if res["verdict"] == "PASS" else 1


def _cmd_diff_guard(args: argparse.Namespace) -> int:
    res = check_diff_guard(
        cwd=args.cwd,
        cached=not bool(args.git_range),
        git_range=args.git_range,
        allow_weakening=bool(args.allow_weakening),
    )
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        mode_desc = f"range={res['range']}" if res.get("range") else "cached"
        waived = " [waived via --allow-weakening]" if (res.get("allow_weakening") and res.get("violations")) else ""
        print(
            f"aek diff-guard: {res['verdict']} "
            f"({mode_desc}, files={res.get('files_inspected', 0)}, violations={len(res['violations'])}){waived}"
        )
        for err in res.get("errors") or []:
            print(f"  ERROR: {err}", file=sys.stderr)
        for v in res.get("violations") or []:
            stream = sys.stdout if res.get("allow_weakening") else sys.stderr
            print(f"  [{v['rule']}] {v['detail']}", file=stream)
    return 0 if res["verdict"] == "PASS" else 1


def _cmd_defer(args: argparse.Namespace) -> int:
    root = getattr(args, "root", ".")
    store_path = getattr(args, "file", None)
    if getattr(args, "run_due", False):
        updated = run_due(root=root, store_path=store_path, dry_run=bool(getattr(args, "dry_run", False)))
        failed = [r for r in updated if r.get("status") == "fail"]
        skipped = [r for r in updated if r.get("dry_run")]
        if args.json:
            print(json.dumps(updated, indent=2, ensure_ascii=False))
        else:
            if not updated:
                print("No deferred checks are due yet.")
            for rec in updated:
                if rec.get("dry_run"):
                    print(f"[DRY-RUN] {rec['label']} (would run oracle)")
                elif rec.get("status") == "pass":
                    print(f"[PASS] {rec['label']}")
                elif rec.get("status") == "fail":
                    print(f"[FAIL] {rec['label']}  exit={rec.get('exit_code', '?')}", file=sys.stderr)
                    if rec.get("stderr"):
                        print(f"       stderr: {rec['stderr'][:200]}", file=sys.stderr)
        return 1 if failed else 0
    if getattr(args, "list_all", False):
        records = list_deferred(root=root, store_path=store_path)
        if args.json:
            print(json.dumps(records, indent=2, ensure_ascii=False))
        else:
            if not records:
                print("No deferred records.")
            else:
                print(format_deferred_summary(records))
        return 0
    # Add a new record
    if not args.label:
        print("Error: provide a label (positional) or --run-due / --list.", file=sys.stderr)
        return 1
    try:
        rec = add_deferred(
            label=args.label,
            verify_after=args.verify_after,
            oracle_cmd=args.oracle_cmd,
            note=getattr(args, "note", "") or "",
            inputs=getattr(args, "inputs", None) or [],
            root=root,
            store_path=store_path,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(rec, indent=2, ensure_ascii=False))
    else:
        va = rec["verify_after"][:10]
        print(f"Recorded deferred {rec['id']} {rec['label']!r} (verify after {va})")
    return 0


def _cmd_contradiction(args: argparse.Namespace) -> int:
    root = getattr(args, "root", ".")
    store_path = getattr(args, "file", None)
    act = getattr(args, "contradiction_cmd", None)
    if act == "add":
        rec = add_contradiction(
            args.claim_a,
            args.claim_b,
            source_a=getattr(args, "source_a", "") or "",
            source_b=getattr(args, "source_b", "") or "",
            note=getattr(args, "note", "") or "",
            evidence=getattr(args, "evidence", "") or "",
            root=root,
            store_path=store_path,
        )
        if args.json:
            print(json.dumps(rec, indent=2, ensure_ascii=False))
        else:
            print(f"Recorded contradiction {rec['id']}: {rec['claim_a']} ⇄ {rec['claim_b']}")
        return 0
    if act == "list":
        records = list_contradictions(root=root, store_path=store_path, status=getattr(args, "status", None))
        if args.json:
            print(json.dumps(records, indent=2, ensure_ascii=False))
        else:
            summary = format_contradictions_summary(records)
            print(summary if summary else "No contradictions.")
        return 0
    if act == "resolve":
        try:
            rec = resolve_contradiction(
                args.id,
                args.by,
                evidence=getattr(args, "evidence", "") or "",
                root=root,
                store_path=store_path,
            )
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(rec, indent=2, ensure_ascii=False))
        else:
            print(f"Resolved contradiction {rec['id']}: {rec['resolution']}")
        return 0
    raise ValueError(f"Unknown contradiction subcommand: {act}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="aek",
        description="Offline content-addressed evidence, claim ledger, and universal hook responder for AI coding harnesses.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    # record
    pr = sub.add_parser("record", help="Record an oracle-bound, content-addressed audit receipt.")
    pr.add_argument("name")
    pr.add_argument("--root", default=".")
    pr.add_argument("--file", default=None)
    pr.add_argument("--inputs", action="append", required=True)
    pr.add_argument("--tier", type=int, choices=AUDIT_TIERS, default=3)
    pr.add_argument("--class", dest="audit_class", choices=AUDIT_CLASSES, default="code")
    pr.add_argument("--verdict", choices=AUDIT_VERDICTS, default="PASS")
    pr.add_argument("--exclude", action="append", default=[])
    pr.add_argument("--note", default="")
    pr.add_argument("--anchor", default="")
    pr.add_argument("--oracle-cmd", default="", help="Executable oracle command (shell=False; binds exit code + output SHA-256).")
    pr.add_argument("--run-oracle", default="", help="Alias for --oracle-cmd.")
    pr.add_argument("--oracle-timeout", type=int, default=DEFAULT_ORACLE_TIMEOUT_S)
    pr.add_argument("--coverage", action="append", default=[])
    pr.add_argument("--council-receipt", default="")
    pr.add_argument("--skip-ledger", default=None)
    pr.add_argument("--snapshot-ts", default="")
    pr.add_argument("--max-input-age-hours", type=float, default=None)
    pr.add_argument("--allow-unverified", action="store_true")
    pr.add_argument("--json", action="store_true")
    pr.set_defaults(func=_cmd_record)

    # verify / status
    for alias in ("verify", "status"):
        pv = sub.add_parser(alias, help="Verify freshness, integrity, snapshot age, and v1 invariants offline.")
        pv.add_argument("--root", default=".")
        pv.add_argument("--file", default=None)
        pv.add_argument("--name", action="append", default=None, help="Verify specific audit receipt name(s) (repeatable or comma-separated).")
        pv.add_argument("--active-only", "--head", dest="active_only", action="store_true", help="Skip historical LEGACY receipts and receipts whose recorded files are all missing.")
        pv.add_argument("--max-input-age-hours", type=float, default=None)
        pv.add_argument("--strict", action="store_true")
        pv.add_argument("--json", action="store_true")
        pv.set_defaults(func=_cmd_verify)

    # remove, prune-legacy & archive
    prm = sub.add_parser("remove", help="Remove a named audit receipt (records append-only tombstone).")
    prm.add_argument("name")
    prm.add_argument("--root", default=".")
    prm.add_argument("--file", default=None)
    prm.add_argument("--reason", default="")
    prm.set_defaults(func=_cmd_remove)

    ppl = sub.add_parser("prune-legacy", help="Archive all LEGACY receipts into tombstones in one pass.")
    ppl.add_argument("--root", default=".")
    ppl.add_argument("--file", default=None)
    ppl.add_argument("--reason", default="archived legacy pre-v1.11 receipt")
    ppl.add_argument("--dry-run", action="store_true")
    ppl.add_argument("--json", action="store_true")
    ppl.set_defaults(func=_cmd_prune_legacy)

    par = sub.add_parser("archive", help="Move STALE/LEGACY receipts from active audits JSON into an append-only archive JSON.")
    par.add_argument("--root", default=".")
    par.add_argument("--file", default=None, help=f"Active audits file (default: {DEFAULT_AUDITS_REL}).")
    par.add_argument("--to", default=DEFAULT_ARCHIVE_REL, help=f"Archive JSON destination (default: {DEFAULT_ARCHIVE_REL}).")
    par.add_argument("--stale", action="store_true", help="Archive STALE receipts.")
    par.add_argument("--legacy", action="store_true", help="Archive LEGACY receipts.")
    par.add_argument("--reason", default="")
    par.add_argument("--dry-run", action="store_true")
    par.add_argument("--json", action="store_true")
    par.set_defaults(func=_cmd_archive)

    # export (SARIF / in-toto)
    px = sub.add_parser("export", help="Export offline verification results as SARIF 2.1.0 or in-toto Statement v1.")
    px.add_argument("--format", choices=("sarif", "in-toto"), default="in-toto")
    px.add_argument("--root", default=".")
    px.add_argument("--file", default=None)
    px.add_argument("--max-input-age-hours", type=float, default=None)
    px.add_argument("--git-commit", default="")
    px.add_argument("--out", default="-")
    px.set_defaults(func=_cmd_export)

    # ledger
    pl = sub.add_parser("ledger", help="Manage grounded claim ledger with depends_on invalidation.")
    pl.add_argument("--file", default=None)
    lsub = pl.add_subparsers(dest="ledger_cmd", required=True)
    pla = lsub.add_parser("add")
    pla.add_argument("claim")
    pla.add_argument("--tier", choices=TIERS, default="VERIFIED")
    pla.add_argument("--source", choices=SOURCES, default="oracle")
    pla.add_argument("--scope", choices=SCOPES, default=DEFAULT_SCOPE)
    pla.add_argument("--evidence", default="")
    pla.add_argument("--depends-on", default="")
    pla.add_argument("--refuted", action="store_true")
    pla.add_argument("--reason", default="")
    pla.add_argument("--oracle-hash", default="")
    pla.add_argument("--id", default=None)
    pla.add_argument("--strict-blind", action="store_true")
    pla.add_argument("--json", action="store_true")
    pla.set_defaults(func=_cmd_ledger)

    plr = lsub.add_parser("refute")
    plr.add_argument("id")
    plr.add_argument("--reason", required=True)
    plr.add_argument("--evidence", default="")
    plr.add_argument("--oracle-hash", default="")
    plr.add_argument("--source", choices=SOURCES, default="oracle")
    plr.add_argument("--json", action="store_true")
    plr.set_defaults(func=_cmd_ledger)

    pli = lsub.add_parser("index")
    pli.add_argument("--max-facts", type=int, default=12)
    pli.add_argument("--scope", choices=SCOPES, default=None)
    pli.set_defaults(func=_cmd_ledger)

    pls = lsub.add_parser("show")
    pls.set_defaults(func=_cmd_ledger)

    # pin
    pp = sub.add_parser("pin", help="Pin durable NEVER/MUST invariants (non-nagging agent default; human pins immutable).")
    pp.add_argument("--file", default=None)
    psub = pp.add_subparsers(dest="pin_cmd", required=True)
    ppa = psub.add_parser("add")
    ppa.add_argument("rule")
    ppa.add_argument("--kind", choices=INVARIANT_KINDS, default="NEVER")
    ppa.add_argument("--scope", default="global")
    ppa.add_argument("--authority", choices=INVARIANT_AUTHORITIES, default="agent")
    ppa.add_argument("--reason", default="")
    ppa.add_argument("--id", default=None)
    ppa.add_argument("--json", action="store_true")
    ppa.set_defaults(func=_cmd_pin)

    ppl2 = psub.add_parser("list")
    ppl2.add_argument("--all", action="store_true")
    ppl2.add_argument("--scope", default=None)
    ppl2.add_argument("--kind", choices=INVARIANT_KINDS, default=None)
    ppl2.add_argument("--json", action="store_true")
    ppl2.set_defaults(func=_cmd_pin)

    ppr = psub.add_parser("remove")
    ppr.add_argument("id")
    ppr.add_argument("--disable", action="store_true")
    ppr.set_defaults(func=_cmd_pin)

    # notice
    pn = sub.add_parser("notice", help="Cross-session portable notice board.")
    pn.add_argument("--file", default=DEFAULT_NOTICES_PATH)
    nsub = pn.add_subparsers(dest="notice_cmd", required=True)
    pnp = nsub.add_parser("post")
    pnp.add_argument("message")
    pnp.add_argument("--tag", choices=VALID_TAGS, default="observation")
    pnp.add_argument("--authority", choices=VALID_AUTHORITIES, default="agent")
    pnp.add_argument("--namespace", default="local/default")
    pnp.add_argument("--ttl-hours", type=int, default=DEFAULT_TTL_HOURS)
    pnp.add_argument("--source", default="")
    pnp.add_argument("--ref", default="")
    pnp.add_argument("--json", action="store_true")
    pnp.set_defaults(func=_cmd_notice)

    pnl = nsub.add_parser("list")
    pnl.add_argument("--limit", type=int, default=12)
    pnl.add_argument("--tag", choices=VALID_TAGS, default=None)
    pnl.add_argument("--namespace", default=None)
    pnl.add_argument("--include-expired", action="store_true")
    pnl.add_argument("--json", action="store_true")
    pnl.set_defaults(func=_cmd_notice)

    # brief
    pb = sub.add_parser("brief", help="Emit a compact subagent inheritance brief.")
    pb.add_argument("--cwd", default=".")
    pb.add_argument("--ledger", default=None)
    pb.add_argument("--audits", default=None)
    pb.add_argument("--notices", default=None)
    pb.add_argument("--scope", default=None)
    pb.add_argument("--max-chars", type=int, default=DEFAULT_BRIEF_MAX_CHARS)
    pb.set_defaults(func=_cmd_brief)

    # hook
    ph = sub.add_parser("hook", help="Stateless native hook responder (stdin JSON -> stdout JSON, exit 0/2).")
    ph.add_argument("--event", choices=("SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop"), default=None)
    ph.add_argument("--cwd", default=None)
    ph.add_argument("--ledger", default=None)
    ph.add_argument("--audits", default=None)
    ph.add_argument("--notices", default=DEFAULT_NOTICES_PATH)
    ph.add_argument("--strict-stop", action="store_true", help="Exit 2 on Stop when any audit receipt is not verified FRESH+PASS.")
    ph.add_argument("--format", choices=("json", "claude", "plain"), default="json")
    ph.set_defaults(func=_cmd_hook)

    # validate
    pval = sub.add_parser("validate", help="Validate a JSON/JSONL file against schemas/v1/.")
    pval.add_argument("path")
    pval.add_argument("--kind", choices=("auto", "receipt", "ledger", "notice", "hook-envelope"), default="auto")
    pval.add_argument("--json", action="store_true")
    pval.set_defaults(func=_cmd_validate)

    # assert (Default-FAIL numeric/JSON + artifact oracle)
    passert = sub.add_parser("assert", help="Default-FAIL numeric/JSON assertions and required artifact checks.")
    passert.add_argument("--metrics", required=True, help="JSON metrics file (e.g. 3D scene physics or UI audit output).")
    passert.add_argument("--assert", dest="assertion", action="append", default=[], help="Assertion expr like 'pendulums == 3' or 'min_distance >= 0.5'.")
    passert.add_argument("--require-file", action="append", default=[], help="Required non-empty artifact file path (repeatable).")
    passert.add_argument("--cwd", default=".")
    passert.add_argument("--json", action="store_true")
    passert.set_defaults(func=_cmd_assert)

    # capture (action-boundary guarded command/SSH output capture)
    pcap = sub.add_parser("capture", help="Run a command under action-boundary checks and capture redacted output to an artifact file.")
    pcap.add_argument("--cmd", dest="command", required=True, help="Shell/SSH command to execute.")
    pcap.add_argument("--out", required=True, help="Artifact log file path (mode 0600, redacted).")
    pcap.add_argument("--cwd", default=".")
    pcap.add_argument("--timeout", type=int, default=DEFAULT_ORACLE_TIMEOUT_S)
    pcap.add_argument("--allow-prefix", action="append", default=[], help="Optional action-boundary allowlist prefix (repeatable).")
    pcap.add_argument("--json", action="store_true")
    pcap.set_defaults(func=_cmd_capture)

    # diff-guard (git diff test/oracle weakening guard)
    pdg = sub.add_parser("diff-guard", help="Fail if git diff deletes/renames tests or oracles, adds .skip/.only, or causes net assertion loss.")
    dg_src = pdg.add_mutually_exclusive_group()
    dg_src.add_argument("--cached", action="store_true", help="Inspect staged diff (default).")
    dg_src.add_argument("--range", dest="git_range", default=None, help="Inspect git commit range (e.g. HEAD~1..HEAD or main...HEAD).")
    pdg.add_argument("--allow-weakening", action="store_true", help="Report weakening violations without failing (exit 0).")
    pdg.add_argument("--cwd", "--root", dest="cwd", default=".")
    pdg.add_argument("--json", action="store_true")
    pdg.set_defaults(func=_cmd_diff_guard)

    # defer (deferred verification: record infra changes as falsifiable hypotheses)
    pdef = sub.add_parser(
        "defer",
        help="Record a deferred verification (future oracle check) or run all due checks.",
    )
    pdef.add_argument("label", nargs="?", default=None, help="Label for the deferred check.")
    pdef.add_argument("--verify-after", default=None, metavar="DATE_OR_OFFSET",
                      help="When to run the check: ISO date (2027-01-07) or offset (7d, 2h, 30m).")
    pdef.add_argument("--oracle-cmd", default=None, help="Shell command; exit 0 = PASS, non-zero = FAIL.")
    pdef.add_argument("--note", default="", help="Human-readable explanation of the hypothesis.")
    pdef.add_argument("--inputs", action="append", default=[], metavar="GLOB",
                      help="Input file globs whose change would invalidate this check (repeatable).")
    pdef.add_argument("--run-due", action="store_true",
                      help="Run all pending checks whose verify-after date has passed.")
    pdef.add_argument("--list", dest="list_all", action="store_true",
                      help="List all deferred records.")
    pdef.add_argument("--dry-run", action="store_true",
                      help="With --run-due: show which checks would run without executing them.")
    pdef.add_argument("--root", default=".")
    pdef.add_argument("--file", default=None, help="Path to deferred.json (default: .ai/deferred.json).")
    pdef.add_argument("--json", action="store_true")
    pdef.set_defaults(func=_cmd_defer)

    # contradiction (observation-fed contradiction register, append-only JSONL)
    pcon = sub.add_parser(
        "contradiction",
        help="Record conflicting claims, list them, and resolve them (append-only JSONL register).",
    )
    csub = pcon.add_subparsers(dest="contradiction_cmd", required=True)
    pca = csub.add_parser("add", help="Record a new open contradiction between two claims.")
    pca.add_argument("--a", dest="claim_a", required=True, help="First claim.")
    pca.add_argument("--b", dest="claim_b", required=True, help="Second (conflicting) claim.")
    pca.add_argument("--source-a", default="", help="Where claim A came from.")
    pca.add_argument("--source-b", default="", help="Where claim B came from.")
    pca.add_argument("--note", default="", help="Human-readable context.")
    pca.add_argument("--evidence", default="", help="Evidence pointer (path:line, URL, receipt id).")
    pca.add_argument("--root", default=".")
    pca.add_argument("--file", default=None, help="Path to contradictions.jsonl (default: .ai/contradictions.jsonl).")
    pca.add_argument("--json", action="store_true")
    pca.set_defaults(func=_cmd_contradiction)

    pcl = csub.add_parser("list", help="List contradictions (open first, then by created_at).")
    pcl.add_argument("--status", choices=CONTRADICTION_STATUSES, default=None, help="Filter by status.")
    pcl.add_argument("--root", default=".")
    pcl.add_argument("--file", default=None, help="Path to contradictions.jsonl (default: .ai/contradictions.jsonl).")
    pcl.add_argument("--json", action="store_true")
    pcl.set_defaults(func=_cmd_contradiction)

    pcr = csub.add_parser("resolve", help="Resolve an open contradiction by appending a resolve event.")
    pcr.add_argument("id", help="Contradiction id (c_<8hex>).")
    pcr.add_argument("--by", dest="by", required=True, help="Resolution: which claim won / how the conflict was settled.")
    pcr.add_argument("--evidence", default="", help="Evidence pointer for the resolution.")
    pcr.add_argument("--root", default=".")
    pcr.add_argument("--file", default=None, help="Path to contradictions.jsonl (default: .ai/contradictions.jsonl).")
    pcr.add_argument("--json", action="store_true")
    pcr.set_defaults(func=_cmd_contradiction)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (FileNotFoundError, KeyError, PermissionError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
