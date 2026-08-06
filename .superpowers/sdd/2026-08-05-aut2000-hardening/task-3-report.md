# Task 3 report: Fresh-session retry coordinator

## Implementation

- Added literal `MAX_AUTH_ATTEMPTS = 2` and `AUTH_RETRY_BACKOFF_SECONDS = 0.5`.
- `lookup()` now creates and closes one fresh `httpx.AsyncClient` per authentication attempt.
- Retryable `AuthenticationAttemptError` and authentication transport failures retry once after 500 ms; deterministic certificate rejection stops immediately.
- Extracted recipient form handling to `_submit_lookup()`. Its transport errors are intentionally outside the authentication retry catch.
- Lookup-form URLs are logged through `sanitize_url()`.

## TDD evidence

The seven new retry tests were added before the implementation and run with:

```powershell
.\venv\Scripts\python.exe -m pytest tests\test_sii_auth.py -k "fresh_client or stops_after or exhaust or transport_failure or retryable_aut2000_status" -v
```

RED result: 7 failures. Before `asyncio` was imported, six tests failed because the expected `src.sii.asyncio.sleep` seam did not exist; the explicit-rejection test failed because `lookup()` leaked `AuthenticationAttemptError` instead of constructing the required `SiiException`.

GREEN result: 7 passed.

## Verification

```text
.\venv\Scripts\python.exe -m pytest tests\test_sii_auth.py -v
20 passed in 0.49s

.\venv\Scripts\python.exe -m pytest -q
26 passed, 1 warning in 1.16s
```

The one warning is the pre-existing `StarletteDeprecationWarning` from `fastapi.testclient`; no new warnings were introduced by this task.

## Self-review

- Exactly two total attempts are bounded by `range(1, MAX_AUTH_ATTEMPTS + 1)`.
- Each attempt owns an `async with self._create_client()` scope, proving a fresh cookie jar and closed connections.
- The successful authentication response is submitted with that same client.
- Submission occurs after the authentication transport catch, preserving the stated non-goal.
