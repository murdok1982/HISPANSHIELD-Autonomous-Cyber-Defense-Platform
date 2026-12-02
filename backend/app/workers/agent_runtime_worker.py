"""Dedicated worker loop for durable agent investigations.

Usage::

    python -m app.workers.agent_runtime_worker --once
    python -m app.workers.agent_runtime_worker --interval 2

Only read-only handlers are registered, so this process cannot execute
defensive actions. It recovers expired leases before each pass, which makes the
runtime survive worker crashes without duplicating completed steps.
"""

from __future__ import annotations

import argparse
import signal
import threading
from typing import Any

from app.core.db import SessionLocal
from app.core.logging import configure_logging, get_logger
from app.modules.agent_runtime.service import recover_expired_leases, run_until_idle

logger = get_logger("hispanshield.agent_runtime_worker")


def run_once(*, max_executions: int = 10, worker_id: str = "agent-runtime-worker") -> dict[str, Any]:
    db = SessionLocal()
    try:
        recovered = recover_expired_leases(db)
        db.commit()
        result = run_until_idle(
            db,
            worker_id=worker_id,
            max_executions=max_executions,
            max_steps_per_execution=50,
        )
        return {"recovered_leases": recovered, **result}
    finally:
        db.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HISPANSHIELD durable agent runtime worker")
    parser.add_argument("--once", action="store_true", help="run a single pass and exit")
    parser.add_argument("--interval", type=float, default=2.0, help="seconds between passes")
    parser.add_argument("--max-executions", type=int, default=10)
    parser.add_argument("--worker-id", default="agent-runtime-worker")
    args = parser.parse_args(argv)
    configure_logging("INFO")
    stop = threading.Event()

    def _request_stop(*_args: Any) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, _request_stop)
    signal.signal(signal.SIGINT, _request_stop)

    while not stop.is_set():
        try:
            result = run_once(max_executions=max(1, args.max_executions), worker_id=args.worker_id)
            logger.info("agent_runtime_pass", extra={"extra_fields": result})
        except Exception:  # pragma: no cover - operational resilience
            logger.exception("agent_runtime_pass_failed")
        if args.once:
            break
        stop.wait(max(0.5, args.interval))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
