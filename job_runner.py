# job_runner.py
import os
import time
from datetime import datetime, timezone
from guard_client import run_guarded


def tick() -> None:
    bucket = datetime.now(timezone.utc).strftime("%Y%m%d%H%M")  # 1分枠
    res = run_guarded(
        agent_id="bot-1",
        action="heartbeat_check",
        amount=0.0,
        idempotency_key=f"hb-{bucket}",
        fn=lambda: "checked",
    )
    print(bucket, res["status"])


if __name__ == "__main__":
    interval = int(os.getenv("INTERVAL_SEC", "60"))
    while True:
        try:
            tick()
        except Exception as e:
            print("err:", e)
        time.sleep(interval)
