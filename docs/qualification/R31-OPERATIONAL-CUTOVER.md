# Relay cutover checks

Use the existing relay, ingress and publication state. Read the signed manifest
and verify the target artifact before making changes. Before scheduling a
cutover, validate a fresh backup with the current executable and rehearse the
forward-only migration on an isolated snapshot. Use a separate systemd
qualification unit to exercise the candidate under production sandbox settings.

After explicit cutover approval, stop the old relay, confirm it is stopped,
validate the pre-upgrade backup, and install the verified executable atomically.
Keep the relay unit and Caddy configuration in place. Verify the restarted
process executable, schema, readiness and existing publications. If a failed
start might have advanced the schema, retain the candidate executable and
follow the existing guarded restore workflow with the relay stopped.

Validate the existing client registrations and each publisher's running binary
after any independently approved publisher restart. Record the observations
privately and keep the pre-upgrade backup until recovery is no longer needed.
