"""The demo job: proves the job system works before any real ML job exists.

It does no real work; it counts seconds and reports progress, exactly the way a real job
(cleaning, training) will report progress later.
"""

from typing import Any

from app.jobs.runner import JobContext


def run_demo_job(ctx: JobContext, params: dict[str, Any]) -> dict[str, Any]:
    """Tick once per second for `seconds` seconds (default 20)."""
    seconds = int(params.get("seconds", 20))
    ctx.log(f"Demo job started: {seconds} steps of 1 second.")

    for step in range(1, seconds + 1):
        ctx.sleep(1.0)  # stops here immediately if the user presses Cancel
        percent = round(step * 100 / seconds)
        ctx.update(progress=percent, message=f"Step {step} of {seconds}")
        ctx.log(f"Step {step}/{seconds} done ({percent}%)")

    ctx.log("Demo job finished.")
    return {"steps": seconds, "note": "The job system works."}
