# Security policy

This is a testing preview. Security fixes target the current `main` branch. Evaluate a deployment in isolation before connecting real traffic.

## Report an issue privately

Use [GitHub private vulnerability reporting](https://github.com/ultran1te/oddleaf/security/advisories/new) if available. If the form is unavailable, ask the maintainer for a private contact through an issue titled **Security contact request**. Keep all technical details out of that issue.

In private, include the commit, affected component, expected behavior and a minimal synthetic reproduction. Never upload access logs, private keys, tokens, customer identifiers or database copies.

## Before enabling real traffic

- Keep the demo on a trusted machine. Follow the [deployment guide](docs/operations.md) for shared environments.
- Limit collector ingress, engine access and outbound destinations. Use transport encryption and separate credentials.
- Treat request metadata, alert payloads, trace databases and backups as sensitive. URLs, IP addresses and custom fields can identify people even after token hashing.
- Keep automatic response actions outside Oddleaf. Test tenant boundaries with synthetic data before routing externally.

A detector can miss abuse and can flag legitimate work. Keep existing gateway protections and application authorization checks in place.
