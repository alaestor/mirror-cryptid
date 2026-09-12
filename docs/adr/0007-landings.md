---
status: accepted
---

# A landing is a credential-device artifact

`landings.<credential>.<device>` records the pairing of a credential and a device, including plugin-owned placement settings and its own generations. It is not a field on either side because one credential may land on multiple devices independently. A `generate-on-card` credential may have only one landing because each generation creates distinct key material.
