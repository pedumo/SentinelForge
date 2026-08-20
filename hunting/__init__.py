"""Autonomous hunting layer.

Discovery + candidate generation + verification engines. Every network request
made by this package passes through hunting.guard (centralized scope
authorization) and hunting.client (rate limiting, retries, caps).
"""