# AUT2000 Authentication Hardening Design

**Date:** 2026-08-05  
**Status:** Approved

## Context

The recipient bridge authenticates against SII's AUT2000 certificate flow before querying `https://palena.sii.cl/cvc_cgi/dte/ce_consulta_rut`. Intermittently, the bridge returns:

```text
SII_RECIPIENT_CERTIFICATE_AUTH_FAILED:
AUT2000 rejected the certificate or kept the session on the login page.
```

The current implementation submits the certificate-login POST with redirects enabled but does not interpret its final response. It then performs one GET against the recipient lookup page and maps any return to the certificate login page to the same generic error. As a result, the bridge cannot distinguish a deterministic certificate rejection from a transient AUT2000 response or a session that has not propagated.

## Goals

- Inspect and classify the actual AUT2000 POST result.
- Retry transient or ambiguous authentication failures once with a completely fresh HTTP session.
- Fail immediately for an explicit deterministic certificate rejection.
- Preserve the existing top-level `SII_RECIPIENT_CERTIFICATE_AUTH_FAILED` error code.
- Return stable diagnostic details without exposing secrets.
- Add deterministic automated coverage for each authentication outcome.

## Non-goals

- Replacing AUT2000 with a different SII authentication protocol.
- Retrying recipient form submission after authentication succeeds.
- Adding distributed circuit breakers, queues, or persistent session storage.
- Validating certificate revocation independently of the response returned by SII.
- Changing the request payload or the `FOUND` and `NOT_FOUND` response contracts.

## Chosen approach

Use a response classifier and a two-attempt coordinator. One authentication attempt runs the existing warmup, entry-page request, certificate POST, and verification probe. The classifier decides whether the attempt succeeded, failed deterministically, or may be retried. Only the retryable result creates a second attempt, after a short backoff, using a newly constructed `httpx.AsyncClient` and therefore a fresh cookie jar and connection pool.

This is preferred over retrying in the same client because stale cookies or connection state may be the cause of the login loop. It is also preferred over retrying every failure because explicit certificate errors cannot be repaired by repetition.

## Components

### AUT2000 response classifier

A pure helper will classify an HTTP response using:

- HTTP status;
- final URL;
- redirect history and redirect targets;
- normalized visible page text; and
- known AUT2000 login and error-page markers.

It will produce one of these internal outcomes:

- `AUTHENTICATED`: the response or subsequent entry-page probe reaches the protected recipient page;
- `CERTIFICATE_REJECTED`: SII explicitly reports an invalid, expired, revoked, disallowed, or otherwise rejected certificate;
- `TRANSIENT_AUT2000`: SII returns a retryable HTTP status, transport failure, or another ambiguous response that is neither a login page nor an explicit rejection;
- `SESSION_NOT_ESTABLISHED`: the certificate POST appears to complete, but the protected entry-page probe remains on the login page.

`TRANSIENT_AUT2000` and `SESSION_NOT_ESTABLISHED` are retryable on the first attempt. `CERTIFICATE_REJECTED` is not.

### Authentication attempt

One authentication attempt will:

1. Create a fresh HTTP client with the certificate and standard headers.
2. Perform the existing SII warmup.
3. GET the protected recipient entry URL.
4. Return immediately if the protected page is already available.
5. Extract the AUT2000 reference and submit the certificate form.
6. Classify the final POST response rather than discarding it.
7. If necessary, probe the protected entry URL once to verify that the authenticated session is usable.
8. Return either the protected response or a structured authentication failure.

The client is always closed at the end of an unsuccessful attempt.

### Retry coordinator

The lookup operation permits at most two complete authentication attempts: the initial attempt and one retry. Before the retry it waits for a fixed 500 ms backoff. The retry reconstructs the HTTP client, repeats warmup, and starts from the protected entry URL. No retry occurs after an explicit certificate rejection.

The retry count is intentionally fixed for this change. Making it configurable is deferred until operational evidence shows a need for different policies.

### Error details

`SiiException` will accept optional string-valued details. The API error response will propagate those details through the existing `details` field.

After authentication ultimately fails, the response keeps:

```text
error_code = SII_RECIPIENT_CERTIFICATE_AUTH_FAILED
```

It also includes:

- `auth_reason`: `CERTIFICATE_REJECTED`, `TRANSIENT_AUT2000`, or `SESSION_NOT_ESTABLISHED`;
- `attempts`: `1` or `2`; and
- `final_url`: the sanitized final URL containing only scheme, host, and path; user information, query parameters, and fragments are removed.

This preserves existing consumers that branch on `error_code` while allowing new consumers and operators to understand the failure.

## Data flow

```text
lookup request
  -> extract PFX once
  -> authentication attempt 1 with client A
       -> authenticated: submit recipient lookup
       -> explicit rejection: return compatible error immediately
       -> retryable failure: close client A
  -> short backoff
  -> authentication attempt 2 with client B
       -> authenticated: submit recipient lookup
       -> failure: return compatible error with structured details
```

Recipient lookup is submitted through the same client that successfully authenticated. A failed client's cookies and connections never cross into the retry.

## Observability and safety

Each attempt logs:

- attempt number;
- request phase;
- HTTP status;
- sanitized final URL and redirect path; and
- the classifier outcome.

Logs and API traces must not contain:

- cookie values;
- PFX data or passwords;
- private-key or certificate contents;
- full response HTML; or
- URL user information or fragments.

Short visible-text excerpts may be used internally for classification but are not returned in full. Existing error messages will be concise and direct operators to `details` and `trace`.

## Error handling

- Network timeouts and transport failures during authentication are classified as `TRANSIENT_AUT2000` and retried once.
- HTTP 429 and 5xx responses during authentication are retryable.
- Explicit SII certificate error pages are classified as `CERTIFICATE_REJECTED` and are not retried.
- A login page after the POST or verification probe is classified as `SESSION_NOT_ESTABLISHED` unless the page contains an explicit certificate rejection marker.
- A blocked/WAF page continues to use `SII_RECIPIENT_REQUEST_BLOCKED` and is not hidden by the authentication retry policy.
- An unrecognized response is treated as `TRANSIENT_AUT2000` on the first attempt and reported with that reason after the second attempt.

## Testing strategy

Tests will use deterministic `httpx` responses or a mock transport; no live SII request or real certificate is required.

Coverage will include:

1. Already-authenticated entry response succeeds without a certificate POST.
2. Certificate POST establishes a usable session on the first attempt.
3. A transient first attempt succeeds through a new client on the second attempt.
4. The first failed client is closed and its cookies are absent from the retry client.
5. An explicit certificate rejection returns after one attempt.
6. A repeated login/session failure exhausts exactly two attempts.
7. HTTP 429, HTTP 5xx, timeout, and transport failures receive one retry.
8. WAF/blocked responses retain `SII_RECIPIENT_REQUEST_BLOCKED`.
9. The API preserves `SII_RECIPIENT_CERTIFICATE_AUTH_FAILED` and includes `auth_reason`, `attempts`, and sanitized `final_url`.
10. Trace output contains useful phase information and no cookie values or certificate secrets.

Tests will be written and observed failing before production behavior is changed.

## Acceptance criteria

- A transient AUT2000 login loop gets one automatic retry using a fresh client.
- A deterministic certificate rejection is not retried.
- Authentication cannot make more than two complete attempts per lookup request.
- Successful authentication continues to use its own session for the recipient form request.
- Existing clients still receive `SII_RECIPIENT_CERTIFICATE_AUTH_FAILED` for final certificate-authentication failure.
- Error details distinguish the final reason and number of attempts.
- Sensitive values never appear in traces or error responses.
- The complete automated test suite passes.
