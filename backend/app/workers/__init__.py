"""Background worker (Day 10): job claiming, revalidation, safe execution.

Run independently of the API: `python -m app.workers.scan_worker --once`.
Nothing in this package is started by FastAPI.
"""
