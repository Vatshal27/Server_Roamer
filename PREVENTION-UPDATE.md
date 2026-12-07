# ServerRoamer HTTP prevention prototype

This add-on is intentionally limited to a fixed loopback-only HTTP gateway for
read-only plain-text resources. It does not modify the running observer,
privileged broker, existing audit files, configuration, systemd units or firewall.

## Apply and validate

Extract the patch in the development repository. Run `sh scripts/run_prevention_validation.sh`.
The script runs five focused regression tests and a paired live HTTP experiment.
The experiment creates disposable loopback servers with ephemeral ports, then
shuts them down. No external target, model output, exploit, credentials or
privileged action is involved. The report measures denial of benign policy
violations, not attack prevention. Direct baseline requests are compared with
requests passed through the gateway. The observer decisions use the same policy
logic but do not enforce on the baseline; backend request counts independently
verify whether each enforced request reached the target. A fixed-window quota
recovers after expiration.

## Optional local preview

For an owned read-only loopback backend already listening on port 8080:

```
PYTHONPATH=src .venv/bin/python -m serverroamer.http_prevention --upstream-port 8080 --port 8088 --route /
```

This is a foreground prototype. It accepts exact approved GET paths only,
rejects client request bodies, ambiguous body framing, unapproved paths and
methods, and limits accepted requests using a global fixed-window budget.
It never forwards client headers or cookies; only an internally constructed GET
is sent to the fixed backend. It returns bounded plain-text representations of
successful backend responses, with restrictive browser headers. It does not
support dynamic queries, authentication, arbitrary methods, TLS, WebSockets,
HTML rendering, normal response headers or redirects. It is not a drop-in WAF or
production reverse proxy. Do not expose this Python HTTP server to the internet.
The single worker and socket idle timeouts do not provide denial-of-service
resistance, total request deadlines or concurrency guarantees. A global quota
can deny legitimate users. Decisions are emitted as JSON on stdout, not linked
into the existing hash-chained audit. Malformed requests rejected by the standard
library may not generate policy decision records.

## Remaining release gates

- Production architecture: adopt a hardened proxy/inline enforcement path,
  prevent backend bypass, support required application routes, TLS and request
  semantics, validate response policy and logging, and verify rollback.
- Security coverage: existing heuristic web indicators and file/process/network
  observations are partial and alert-only; application authorization, injection
  safety and host protection are not comprehensively enforced. Preserve existing
  SSH evidence and management protections.
- Live evaluation: current paired checks cover only explicitly defined benign
  policy violations; previous 12 defensive checks include synthetic fixtures.
  Actual exploit outcomes and attack prevention rates remain unmeasured.
  WhiteRabbitNeo is not connected to an execution interface. No autonomous
  exploitation integration is supplied.
- Operational verification: confirm installed versions, reboot persistence,
  sustained telemetry, private audit integrity and bounded retention; temporary
  lab HTTP log collector is not permanent. Process coverage under systemd is
  restricted. ML is intentionally disabled.
- Final documentation and reviewed release commit; never include private audit
  records or lab reports in a public repository.
