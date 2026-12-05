# Operator notifications

ServerRoamer currently emits structured records to the systemd journal; it does not deliver remote notifications. Choose the destination, recipient, and secret-delivery mechanism before enabling an external notifier. Never put webhook tokens, SMTP passwords, or API keys in JSON, unit files, source control, or chat.

For a production setup, provision a dedicated alert mailbox or a private HTTPS webhook and store credentials in a root-readable systemd credential or secret manager. Configure delivery retry/backoff, TLS verification, bounded payloads, deduplication, and an independent failure heartbeat. Test with a synthetic alert and verify receipt at the destination. Until those choices are supplied and tested, rely on the journal only as local evidence, not as an operator notification guarantee.
