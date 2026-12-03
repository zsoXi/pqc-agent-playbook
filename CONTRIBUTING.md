# Contributing

Contributions that improve cryptographic accuracy, keep standards references current, add verified examples, or improve CBOM detection are welcome.

## Standards for Cryptographic Changes

1. **Cite primary sources.** Any change to algorithm status, key sizes, protocol parameters, or security advisories must reference primary specifications or official advisories (NIST FIPS/SP/IR, IETF RFCs/drafts, BSI TR-02102, ANSSI guidance, or vendor release notes).
2. **State operational trade-offs honestly.** Distinguish between finalized standards, draft specifications, and non-standard constructions. Never present an experimental or non-standard protocol as drop-in production configuration.
3. **Preserve agent safety guardrails.** Directives must remain deterministic and fail-closed. Never recommend deleting or rotating keys prior to decryptability verification and rollback testing.
4. **Keep examples verifiable.** Configuration snippets in `examples/` must reflect real parameter names and tested versions, with placeholder keys and RFC 5737 / RFC 1918 addresses only.

## Local Validation

Before opening a pull request, run the full validation suite:

```sh
python3 -m unittest discover -s tests -v
python3 tools/cbom_scan.py --self-check
```

## Licensing

All contributions are licensed under the [Apache License 2.0](LICENSE).
