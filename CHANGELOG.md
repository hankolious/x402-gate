# Changelog

## 0.1.4

Docs and tests. Every public function now carries a doc comment, and there is a test suite
with known answer checks for the keccak hashing, the settlement calldata against a viem
reference, and the uint256 range property that the 0.1.0 bug turned on. No behaviour change.

## 0.1.3

Adds self settlement. Two new helpers let your canister execute the payment on chain
itself, without a facilitator: `transferWithAuthData` builds the EIP-3009
transferWithAuthorization calldata, and `settleCalldata` pulls the fields from a verified
payment payload and returns that calldata ready to sign. See the readme for the flow and an
important note about HTTPS outcalls on the Internet Computer.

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
