# tlsa_resolver

Resolve DNS TLSA records with **local DNSSEC validation**, and match TLS
certificates against them (DANE, RFC 6698 / RFC 7671).

Queries go through the operating system's resolver, so they follow the
device's DNS settings (DHCP, VPN, Android Private DNS). The answers are not
trusted as they come: the library fetches the RRSIG, DNSKEY, DS, NSEC and
NSEC3 records and checks the whole chain of trust itself, from the IANA root
trust anchors down to the TLSA record.

```dart
import 'package:tlsa_resolver/tlsa_resolver.dart';

// Reuse it: validated zone keys are cached. In a Flutter app, validate on
// a background isolate so signature checks never stall the UI.
final resolver = TlsaResolver.inBackground();

final result = await resolver.lookup('mail.example.com', port: 25);

switch (result.status) {
  case SecurityStatus.secure:
    // result.usableRecords holds authenticated TLSA records (may be empty:
    // the absence of TLSA is proven too).
  case SecurityStatus.insecure:
    // The name is in an unsigned zone: DANE does not apply.
  case SecurityStatus.bogus:
  case SecurityStatus.indeterminate:
    // Validation failed or no answer: do not fall back to plain TLS
    // silently; defer or refuse the connection (result.reason says why).
}

// After the TLS handshake, check the server's chain (DER, leaf first):
final verdict = DaneVerifier.verify(result, chain, pkixValidated: platformSaidOk);
switch (verdict.outcome) {
  case DaneOutcome.verified:
    // accept
  case DaneOutcome.needsChainCheck:
    // DANE-TA or PKIX-TA matched: accept only after checking that the leaf
    // chains to chain[verdict.match!.certificateIndex] and its name matches.
  case DaneOutcome.notApplicable:
    // no DANE: ordinary certificate validation decides
  case DaneOutcome.mismatch:
  case DaneOutcome.lookupFailed:
    // reject
}
```

`TlsaResolver.inBackground()` runs the validator, its transport and its key
cache on a long-lived background isolate (`IsolateValidator`); call
`resolver.close()` when done, as the isolate keeps the program alive. Plain
`TlsaResolver()` validates on the calling isolate, which suits command-line
tools and servers.

## Status

This is a young package. The DNSSEC validator is written for it in Dart and
has **not been independently audited**. In its place:

* Unit tests run the validator against a signed test hierarchy, including
  tampered signatures, forged denials, stripped records and KeyTrap-style
  key-tag collisions.
* Project Wycheproof's test vectors check the Ed25519, ECDSA and RSA
  signature verification. All 210 Ed25519 vectors also pin the behaviour
  of the `ed25519_edwards` package itself, so an update that changes it
  fails CI, and so do the 12 edge cases of ed25519-speccheck, on which
  Ed25519 libraries disagree. Ed25519 keys and signatures built on
  small-order points, which that package accepts (with the identity key
  any signature verifies), are refused, as libsodium does.
* A differential test compares every answer with Unbound on about 950 live
  lookups across many TLDs, algorithms and denial types, and the ~100
  deliberately broken zones of extended-dns-errors.com, in CI on every push
  and weekly. The only difference is Ed448 (see below).
* A fuzz test corrupts resolver responses and checks that no tampered
  answer is ever reported as secure.
* A second fuzz test changes certificates (fields removed, swapped, resized
  across length boundaries, lengths in long form, corrupted bytes) and
  checks that the DER walk that finds the public key for DANE selector 1
  agrees with a strict reference reader, and on unchanged certificates with
  OpenSSL, so a TLSA record cannot match a key other than the one the
  server's certificate holds.
* A third fuzz test runs the UDP/TCP and DoH transports against hostile
  local servers and checks that each query ends within its timeout with an
  answer or a `DnsTransportException`, never another error.
* A fourth fuzz test corrupts DNS messages and checks the parser below the
  validator: it throws only `FormatException`, and whatever it accepts
  re-encodes, with or without name compression, to the same message.
* CI holds the validation code to at least 98% line coverage, and a weekly
  job plants about 40 bugs, one at a time, in the checks that keep forged
  data out (a skipped signature check, a denial accepted without its
  proof, a DANE-TA match reported as verified, ...) and fails unless the
  tests catch every one.
* A CI job compares the built-in root trust anchors with IANA's list, so a
  root key rollover or revocation is noticed when it is announced.
* The live suite in `device_test/` passes on an iPhone (iOS 27) over Wi-Fi
  and mobile data, and on a Pixel 6a (Android 17) over mobile data, through
  the system resolver and DNS over HTTPS.

Known limits:

* Ed448 (DNSSEC algorithm 16) is not supported; zones signed only with it
  are treated as unsigned.
* The root trust anchors are built in and do not update themselves
  (RFC 5011): a future root key rollover needs a package update, or pass
  `trustAnchors`. Both KSK-2017 (key tag 20326) and KSK-2024 (38696) are
  trusted across the current rollover; KSK-2017 will be removed in a
  release after IANA revokes it.
* NSEC3 opt-out (RFC 5155 §6) lets a zone leave unsigned delegations out
  of its NSEC3 chain, so where a zone uses it, an attacker can claim that a
  name which does not exist lies below an unsigned delegation and get an
  insecure answer for it. RFC 5155 accepts this risk. It cannot reach
  names that exist, since every ancestor of a real record does too, so it
  only matters for names answered from a wildcard.
* DANE-TA (usage 2) and PKIX-TA (usage 0) matches on a CA certificate come
  back as `DaneOutcome.needsChainCheck`, not `verified`: building and checking the certificate path to the matched
  anchor, and the name check, are up to the caller.
* `lookup` takes ASCII host names only; pass internationalised names in
  their A-label (`xn--`) form.
* Clock tolerance cuts both ways. Signatures count up to `clockSkew`
  (default one hour) outside their validity period, so a phone whose clock
  is a little off still validates; but for that hour an attacker can also
  replay a signed answer whose signature has just expired, such as a TLSA
  record the zone has since replaced. Zones re-sign well before expiry, so
  this only matters for data changed shortly before its old signature ran
  out. Where the clock is trustworthy (servers with NTP), a few minutes, or
  `Duration.zero`, closes most of that window.

Please report security problems privately through GitHub's security
advisories for [mebur/tlsa_resolver](https://github.com/mebur/tlsa_resolver/security/advisories/new),
not in public issues.

## Platforms

| Platform | System resolver API | Notes |
|---|---|---|
| Android 10+ (API 29) | `android_res_nsend` (NDK), default network | Needs the `INTERNET` permission. Looked up at run time, so the library loads on older versions but throws `DnsTransportException`. |
| iOS, macOS | `res_nsend` (libresolv) | Sandboxed macOS apps need `com.apple.security.network.client`. |
| Linux | `res_nsend` (glibc libresolv) | |
| Windows, Android < 10 | — | Use `DirectDnsTransport`. |
| Web | — | Not supported (no raw DNS). |

Any `DnsTransport` can be plugged in. `DirectDnsTransport` talks UDP/TCP
straight to a resolver of your choice:

```dart
final resolver = TlsaResolver(
  transport: DirectDnsTransport(InternetAddress('9.9.9.9')),
);
```

`DohTransport` sends queries over DNS over HTTPS (RFC 8484), for networks
whose resolver strips DNSSEC records or should not see the queries. The
answers are still validated locally:

```dart
final resolver = TlsaResolver.inBackground(transport: DohTransport.cloudflare());
```

It uses `dart:io`'s HTTP/1.1 client, so the server must accept HTTP/1.1;
Cloudflare and Google do, Quad9's DoH service requires HTTP/2.

The native code is compiled by the package's build hook (`hook/build.dart`,
`package:native_toolchain_c`); there are no platform plugin classes.

The system resolver only has to pass DNSSEC records through (EDNS0 with the
DO bit). Most public and ISP resolvers do. Ones that strip them make every
signed name come back `bogus`, which is the safe failure.

Queries advertise a 1232-byte UDP payload (RFC 9715). Larger signed answers
come back truncated and are fetched again over TCP, so DNS over TCP (port 53)
must not be blocked; where it is, `DohTransport` works over HTTPS instead.

## What gets validated

* RRSIG verification for RSA/SHA-1, RSA/SHA-256, RSA/SHA-512, ECDSA P-256 and
  P-384, and Ed25519 (algorithms 5, 7, 8, 10, 13, 14, 15). Zones signed only
  with unsupported algorithms are treated as insecure (RFC 4035 §5.2).
* DS digests SHA-1, SHA-256 and SHA-384. A SHA-1 DS is ignored when the
  same DS set has a stronger digest (RFC 4509 §3).
* `sha1:` sets how the SHA-1 based algorithms (RSASHA1, RSASHA1-NSEC3-SHA1
  and SHA-1 DS digests) are treated: `Sha1Policy.accept` (default) validates
  them, `unsupported` makes zones that depend on them `insecure`, and
  `reject` makes them `bogus`.
* Chain of trust from the root KSKs 20326 (KSK-2017) and 38696 (KSK-2024).
  Pass `trustAnchors:` to `DnssecValidator` to use others.
* Authenticated denial of existence with NSEC (RFC 4035) and NSEC3
  (RFC 5155), including NXDOMAIN, NODATA, empty non-terminals, wildcard
  answers and wildcard NODATA.
* Insecure delegations must be proven: an NSEC/NSEC3 record from the signed
  parent showing NS without DS (or an NSEC3 opt-out span). A resolver that
  strips signatures therefore yields `bogus`, never `insecure`.
* CNAME chains (every link is validated; the result is the weakest link) and
  CNAMEs synthesised from signed DNAMEs.
* NSEC3 with more than 150 iterations is treated as insecure (RFC 9276).
* Bounded work per lookup against KeyTrap-style attacks (CVE-2023-50387):
  at most 4 keys tried per signature, 8 signatures per RRset and
  `maxSignatureChecks` (default 64) verifications per lookup. RSA keys must
  be 512–4096 bits (RFC 3110) with an exponent of at most 8 bytes, and
  ECDSA keys must be points on the curve.
* Each lookup is capped at `maxQueries` DNS queries (default 64) and
  `timeout` (default 20 s), including the queries for zone keys and proofs;
  past either it is `indeterminate`. A resolver cannot keep a lookup busy
  with long delegation chains or slow answers.

```dart
final resolver = TlsaResolver(
  validator: DnssecValidator(
    const NativeDnsTransport(),
    sha1: Sha1Policy.unsupported,
    maxQueries: 32,
    maxCachedZones: 200,
    timeout: const Duration(seconds: 10),
  ),
);
```

## Why an answer is not secure

`result.reason` explains a non-secure answer in words; `result.error` gives a
`ValidationError` for programs to act on (`signatureExpired`,
`signatureNotYetValid`, `dnskeyMissing`, `rrsigsMissing`, `nsecMissing`,
`networkError`, ...). Each carries `edeCode`, the closest Extended DNS Error
code (RFC 8914). Plainly unsigned zones and NSEC3 opt-out are insecure
without an error.

```dart
if (result.error == ValidationError.signatureNotYetValid) {
  // Probably the device clock: tell the user rather than blame the server.
}
```

## Where TLSA records are looked up

`lookup(host, port: …)` follows RFC 7671 §7. When `host` is an alias whose
CNAME chain validates, the records are looked up at the chain's final target
first and at `host` only if the target has none; with an insecure chain,
`host` alone is used. `result.answer.name` says which name answered. A bogus
or unanswered address lookup is returned as a failure rather than a
fallback. The address lookup is one extra query per call (apps usually
resolve the address anyway). `followCname: false` skips it, and `lookupName`
takes an explicit owner name such as `_25._tcp.mail.example.com`.

## DANE matching

`DaneVerifier.verify` follows RFC 7671:

* **DANE-EE (3)** matches the leaf certificate only; no PKIX or name checks.
* **DANE-TA (2)** matches any certificate in the presented chain, and the
  outcome is `needsChainCheck` rather than `verified`: anchor certificates
  are public, so anyone can send one after a leaf of their own. Accept only
  after checking that the leaf chains to the matched certificate
  (`verdict.match!.certificateIndex`) and that its name matches the
  service. This library does not build X.509 paths. A match that needs no
  further checks (DANE-EE, or a PKIX usage with `pkixValidated`) is
  preferred when there is one.
* **PKIX-TA (0) / PKIX-EE (1)** only count when `pkixValidated` is true.
  A PKIX-TA match on a certificate after the leaf is also `needsChainCheck`:
  ordinary validation may have used another CA, so check that the matched
  certificate is in the path that was validated.
* Records with unknown parameters or wrong digest lengths are ignored.

`DaneVerifier.recordFor(certDer)` computes the record to publish (default
`3 1 1`).

## TLS connections with dart:io

`SecureSocket` hands over the server's leaf certificate and nothing else of
the chain, and only lets you overrule ordinary validation through
`onBadCertificate`. That is enough for **DANE-EE**, the usage almost every
DANE server publishes (SMTP servers in particular), and for PKIX-EE. It is
not enough for DANE-TA or PKIX-TA, which need the chain; with `dart:io`,
servers that publish only those cannot be verified, and the connection
should be refused rather than let through on ordinary validation alone.

```dart
Future<SecureSocket> connectWithDane(TlsaResolver resolver, String host, int port,
    {bool pinned = false}) async {
  final tlsa = await resolver.lookup(host, port: port);
  // Bogus or failed: do not fall back to ordinary validation (RFC 7672 §2.2).
  if (tlsa.isFailure) throw DaneException('TLSA lookup failed: ${tlsa.reason}');
  // Your own backend (see below): no records means no connection.
  if (pinned && !tlsa.daneApplies) throw DaneException('$host has no TLSA records');

  var pkixValidated = true;
  final socket = await SecureSocket.connect(host, port, onBadCertificate: (_) {
    // Ordinary validation failed. Without DANE that is final; with DANE,
    // finish the handshake and judge the leaf below. (The certificate passed
    // here is the one that failed, which is not always the leaf.)
    pkixValidated = false;
    return tlsa.daneApplies;
  });
  if (!tlsa.daneApplies) return socket; // no DANE: ordinary validation decided

  final leaf = socket.peerCertificate;
  if (leaf != null &&
      DaneVerifier.verify(tlsa, [leaf.der], pkixValidated: pkixValidated).isVerified) {
    return socket;
  }
  socket.destroy(); // DANE applies and does not match: refuse
  throw DaneException('certificate matches no TLSA record of $host');
}
```

(`DaneException` is an exception class of your own.) A DANE-EE match is
accepted even when the certificate is self-signed, expired or for another
name, which is what DANE-EE means (RFC 7671 §5.1). For STARTTLS (SMTP on
port 25), do the same with `SecureSocket.secure` on the plain socket after
the `STARTTLS` exchange.

`tool/dane_connect.dart` is this function as a command-line tool, and
`test/dane_connect_test.dart` checks it against a local server with a
self-signed certificate:

```sh
dart run tool/dane_connect.dart www.freebsd.org        # matches its 3 1 1 record
dart run tool/dane_connect.dart www.google.com         # no DANE: ordinary validation
dart run tool/dane_connect.dart www.freebsd.org --connect www.debian.org   # refused
```

## Pinning your own backend's certificate

For a backend you run, DANE works as a certificate pin that lives in DNS
instead of in the app: publish the hash of the server's public key in a
TLSA record, and have the app refuse any server that does not match it,
and any answer without the record. Changing the key then means changing a
DNS record, not shipping an app update.

**1. Publish the record.** The zone must be signed with DNSSEC. A `3 1 1`
record (DANE-EE, public key, SHA-256) pins the key, so renewing the
certificate with the same key needs no DNS change:

```sh
openssl x509 -in cert.pem -noout -pubkey | openssl pkey -pubin -outform DER \
  | openssl dgst -sha256 | sed 's/^.* //'
```

```text
_443._tcp.api.example.com. 3600 IN TLSA 3 1 1 <that hash>
```

`DaneVerifier.recordFor(certDer)` computes the same record in Dart. Check
that it validates with `dart run tool/probe.dart _443._tcp.api.example.com`
(it must say secure).

**2. Connect only through it.** `connectWithDane` from above with
`pinned: true` refuses a host without secure TLSA records. For HTTP, hand
it to `HttpClient` as its connection factory, so the certificate is checked
before anything, auth headers included, is sent:

```dart
HttpClient pinnedHttpClient(TlsaResolver resolver) => HttpClient()
  // Through a proxy the client would not see the backend's certificate.
  ..findProxy = ((_) => 'DIRECT')
  ..connectionFactory = (uri, proxyHost, proxyPort) async {
    if (uri.scheme != 'https') throw DaneException('not HTTPS: $uri');
    // HttpClient uses the SecureSocket as it is, without securing it again.
    return ConnectionTask.fromSocket(
        connectWithDane(resolver, uri.host, uri.port, pinned: true), () {});
  };
```

```dart
final resolver = TlsaResolver.inBackground();
final client = pinnedHttpClient(resolver);
final response = await (await client.getUrl(Uri.parse('https://api.example.com/v1/me'))).close();
```

The certificate does not need to come from a public CA: a DANE-EE match is
enough, so a self-signed certificate works too. Using one from a public CA
anyway keeps the backend usable by browsers and other clients.

**3. Changing the key.** Publish a second `3 1 1` record for the new key
next to the old one, wait at least the record's TTL so resolvers have
dropped the old answer, switch the server to the new key, then remove the
old record. Both records match during the switch, so no client is locked
out.

**What you trust instead.** Not the hundred-odd public CAs, but the DNSSEC
chain to your zone: the root, your TLD, your registrar and whoever hosts
your DNS. Anyone who can change your zone can change the pin, so protect
that account like the server's key. And if the zone's signatures break or
expire, the app cannot connect at all, as with any pin: monitor the
record, for example with the `probe` tool.

`tool/dane_connect.dart` contains both functions, and
`test/dane_connect_test.dart` checks against a local HTTPS server that a
matching backend is reached and that nothing is sent to one that does not
match:

```sh
dart run tool/dane_connect.dart https://www.freebsd.org/ --pinned   # HTTP 200
dart run tool/dane_connect.dart https://www.google.com/ --pinned    # refused: no TLSA
```

## Development

```sh
dart test                 # unit tests + live DNS tests
dart test -x network      # offline only
dart run tool/probe.dart _25._tcp.mail.ietf.org

flutter test --coverage -x network && dart run tool/coverage.dart
dart run tool/mutants.dart          # plant bugs, expect the tests to fail
dart run tool/root_anchors.dart     # built-in anchors against IANA's list
```

Releases are published to pub.dev by `.github/workflows/publish.yaml` when
a tag `vX.Y.Z` matching the pubspec version (with a CHANGELOG entry) is
pushed. It authenticates with GitHub's OIDC token, so no pub.dev
credential is stored anywhere, and it runs the tests before publishing.

### Differential testing against Unbound

`tool/differential.dart` looks up about 950 names with this validator and
with Unbound's `unbound-host`, which recurses and validates independently,
using the same root trust anchors, and lists every answer they disagree on.
The corpus covers signed and unsigned domains across many TLDs, denial
proofs for missing names, DANE for SMTP at each domain's mail servers, and
RootCanary's test zones for every algorithm, DS digest and NSEC type, each
with a validly and an invalidly signed name. It also covers the subdomains
of [extended-dns-errors.com](https://extended-dns-errors.com), each broken
in one way (bad DS, missing or bad DNSKEYs, expired or missing signatures,
broken NSEC3 chains, high NSEC3 iteration counts, lame servers), with a
lookup at each subdomain and one below it for the denial proof.

```sh
brew install unbound            # or: apt-get install unbound-host
dart run tool/differential.dart               # validator via 9.9.9.9
dart run tool/differential.dart --system      # via the system resolver
```

On a host without working IPv6 (GitHub's runners, for one), add
`--unbound-config tool/unbound-host.conf`, or `unbound-host` waits on every
name server's IPv6 address and most lookups fail.

It exits with 1 when the two disagree on whether an answer is secure, on the
status, or on the data of a secure answer. Expected differences are listed
in the tool with their reason; currently that is only Ed448 (algorithm 16),
which this package does not support. CI runs it on every push and weekly;
a run the network spoils (exit code 2) is retried once and then only warns.

* Signatures count up to `clockSkew` (default one hour) outside their
  validity period, since phone clocks are often a few minutes off;
  `Duration.zero` is strict. The flip side is that an expired signature
  can be replayed for that long. Zone keys are cached no longer than their
  TTLs or their signature's lifetime, and not at all when only the
  tolerance let the signature count. A signature that is still outside reports
  `signatureExpired` or `signatureNotYetValid`.
* `negativeTrustAnchors` (RFC 7646) maps domains whose DNSSEC is known to be
  broken to the time the exception ends; until then, answers at or below
  them are insecure instead of bogus. Use them briefly: meanwhile a forged
  answer there is accepted as merely insecure.
* Zone keys are cached for their TTL, for at most `maxCachedZones` zones
  (default 1000); past that the least recently used zone is dropped.

### Native code

The C shim checks its arguments (null buffers, non-positive lengths and
timeouts) before calling the platform API, and the build hook compiles it
with `-Wall -Wextra -Wformat=2 -fstack-protector-strong -D_FORTIFY_SOURCE=2`
for clang and gcc. CI also builds it with `-Werror`, `-Wconversion` and
friends, and runs `test/native/shim_test.c` under AddressSanitizer and
UndefinedBehaviorSanitizer on Linux and macOS:

```sh
mkdir -p build && cc -std=gnu11 -Wall -Wextra -Werror -g -fsanitize=address,undefined \
  -Isrc src/tlsa_resolver.c test/native/shim_test.c -lresolv -o build/shim_test && build/shim_test
```

### Crypto test vectors and fuzzing

`test/wycheproof_test.dart` runs Project Wycheproof's Ed25519, ECDSA and
RSA PKCS#1 signature vectors (vendored in `test/wycheproof/`) through the
signature checks. `test/ed25519_test.dart` runs every Ed25519 vector,
including the ones Wycheproof marks "acceptable", against the
`ed25519_edwards` package directly and pins its outcomes, so a dependency
update that changes any of them fails. It does the same with the 12
[ed25519-speccheck](https://github.com/novifinancial/ed25519-speccheck)
cases (vendored in `test/ed25519_speccheck/`) from "Taming the many
EdDSAs": the package matches Go, BoringSSL and OpenSSL 3 on them, and
`verifySignature`, which also refuses small-order points, matches
libsodium. `test/fuzz_test.dart` corrupts responses on the way to
the validator (bit flips, truncation, dropped, duplicated and moved records,
replayed signed records, forged denials) and checks that a lookup never
throws and never comes out secure with anything but the untampered answer.

```sh
FUZZ_ITERATIONS=100000 dart test test/fuzz_test.dart   # longer run
FUZZ_SEED=1234 dart test test/fuzz_test.dart           # replay a failure
```

`device_test/` is a Flutter app that runs a live test suite on a phone or
tablet; see its README.

The offline tests run the validator against a fake resolver serving an
Ed25519-signed test hierarchy, covering both the success paths and the
tampering cases.
