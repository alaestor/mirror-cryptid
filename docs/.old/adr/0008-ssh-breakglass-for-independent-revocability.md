# SSH break-glass is retained for independent revocability, not availability

The backup-capability rule (`min` confidentiality, `max` availability) argues SSH
break-glass is unnecessary: SSH is pure authentication, and a lost signing key is simply
replaced, not restored. We're keeping it anyway, for a different reason the rule doesn't
capture: a lost or compromised token lets the operator break-glass in and revoke/rotate the
resident key immediately and independently, without needing to already have removed
physical access or waiting on anything else. In practice this is unlikely to matter — a
stolen token still requires its PIN, which locks out after repeated failures — but it's
cheap, deliberate defense-in-depth rather than an oversight the backup-rule table would
otherwise flag.
