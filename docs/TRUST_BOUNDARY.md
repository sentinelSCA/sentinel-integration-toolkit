# Trust boundary

## Trusted components

- Independently configured Sentinel public key
- Independently configured expected worker identity
- Trusted local request context
- Toolkit verification implementation
- Trusted clock
- Approved executor integration

## Untrusted inputs

- Authorization response bodies before verification
- Unsigned response metadata
- External agent-proposed actions
- Caller-supplied identifiers
- Runtime output

## Initial profile limitations

Virtuals Worker V1 provides signed worker decisions.

An execution permit identifier is covered by the signed
decision; it is not independently signed.

Tenant binding and live revocation are not established
by the inspected authorization contract.

Cryptographic verification must not independently
trigger execution.

The initial verification component has no authority
to dispatch workloads.
