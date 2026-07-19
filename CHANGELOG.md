# Changelog

## 0.1.2

Docs. Added the project links to the readme. No code change from 0.1.1.

## 0.1.1

Security fix. Do not use 0.1.0.

verifyPayment now rejects value, validAfter and validBefore that fall outside the
uint256 range. The EIP-712 struct binds these fields modulo 2^256, so without the check
an attacker could put value = 2^256 in the JSON (which the amount check reads as a huge
number) while signing a real authorization for value 0 (which the hash binds), and pass
the paywall for a zero payment. The same trick could revive an expired authorization.
The three fields are now bounded before they are compared or hashed.

Also fixed a case sensitivity bug: authorization.to is now compared against a lowercased
payTo, so a checksummed payTo no longer rejects legitimate payments.

## 0.1.0

Initial release.
