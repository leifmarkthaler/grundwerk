Vendored for the tests only (never shipped in the package): `canonicalize` 5.1.0 by Samuel Erdtman,
co-author of RFC 8785 - https://github.com/erdtman/canonicalize, Apache-2.0 (LICENSE here).
Unchanged copy of lib/canonicalize.js from the npm tarball canonicalize-5.1.0.tgz
(sha256 of the file: c1d0195af2a0748454b06af8f218e5c90415c19d39154d0058fee8229c12d859).
Vendored so the cross-language check runs offline (no npm install).

License compliance (Apache-2.0, section 4): the full license text is kept here (LICENSE); the upstream
package ships no NOTICE file and the source file carries no copyright header to retain; the file is
not modified (its SHA-256 above is checked by tests/test_decision_hash.py). It is a test fixture only:
not in the wheel or the source archive, not a runtime requirement.

Grundwerk itself is MIT-licensed from 0.1.3; this vendored file keeps its own Apache-2.0 license.
