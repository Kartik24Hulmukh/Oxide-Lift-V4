"""CLI registration for signed, local copy-on-write lifecycle control."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from oxidelift.shadow.cow_lifecycle import (
    create_local_control,
    destroy_local_control,
    verify_local_cleanup,
)
from oxidelift.shadow.provider_policy import DEFAULT_BRANCH_TTL_SECONDS
from oxidelift.util import sha256_bytes


def _path(value: str) -> Path:
    return Path(value).expanduser()


def _json_out(value: object) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def cmd_create(args: argparse.Namespace) -> int:
    control = create_local_control(
        root=_path(args.root),
        source_root=_path(args.source_root),
        source=args.source,
        ttl_seconds=args.ttl_seconds,
        manifest_path=_path(args.manifest),
        signing_key=_path(args.signing_key),
    )
    _json_out(
        {
            "ok": True,
            "provider": "local",
            "branch_id_sha256": "sha256:"
            + sha256_bytes(control.branch_id.encode("utf-8")),
            "control_manifest": str(_path(args.manifest)),
        }
    )
    return 0


def cmd_destroy(args: argparse.Namespace) -> int:
    _json_out(
        destroy_local_control(
            manifest_path=_path(args.manifest),
            root=_path(args.root),
            trusted_key_id=args.trusted_key_id,
        )
    )
    return 0


def cmd_verify_cleanup(args: argparse.Namespace) -> int:
    result = verify_local_cleanup(
        manifest_path=_path(args.manifest),
        root=_path(args.root),
        trusted_key_id=args.trusted_key_id,
        finalise=args.finalise,
    )
    _json_out(result)
    return 0 if result["ok"] else 1


def register(shadow_sub: Any) -> None:
    cow = shadow_sub.add_parser(
        "cow", help="signed local copy-on-write branch lifecycle operations"
    )
    cow_sub = cow.add_subparsers(dest="cow_command", required=True)

    create = cow_sub.add_parser("create", help="create a local branch and signed control state")
    create.add_argument("--provider", choices=("local",), default="local")
    create.add_argument("--root", required=True)
    create.add_argument("--source-root", required=True)
    create.add_argument("--source", required=True)
    create.add_argument("--ttl-seconds", type=int, default=DEFAULT_BRANCH_TTL_SECONDS)
    create.add_argument("--manifest", required=True)
    create.add_argument("--signing-key", required=True)
    create.set_defaults(func=cmd_create)

    destroy = cow_sub.add_parser(
        "destroy", help="verify signed ownership and idempotently destroy a local branch"
    )
    destroy.add_argument("--provider", choices=("local",), default="local")
    destroy.add_argument("--root", required=True)
    destroy.add_argument("--manifest", required=True)
    destroy.add_argument("--trusted-key-id", required=True)
    destroy.set_defaults(func=cmd_destroy)

    verify = cow_sub.add_parser(
        "verify-cleanup", help="verify branch absence and optionally remove control state"
    )
    verify.add_argument("--provider", choices=("local",), default="local")
    verify.add_argument("--root", required=True)
    verify.add_argument("--manifest", required=True)
    verify.add_argument("--trusted-key-id", required=True)
    verify.add_argument("--finalise", action="store_true")
    verify.set_defaults(func=cmd_verify_cleanup)
