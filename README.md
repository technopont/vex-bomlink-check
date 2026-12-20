# vex-bomlink-check

Checks that a CycloneDX VEX document is correctly linked to its SBOM through BOM-Link references.

A VEX kept separate from its SBOM must point to components with a BOM-Link
(`urn:cdx:<serialNumber>/<version>#<bom-ref>`). A plain local `bom-ref` only makes
sense inside the SBOM that defines it, and some tools then cannot match the VEX
analysis to any component.

## What it checks

- the SBOM has a `serialNumber` in UUID format;
- every `affects.ref` in the VEX is a BOM-Link, not a local reference;
- the serial number and version in each BOM-Link match the SBOM;
- the referenced component exists in the SBOM.

## Usage

```
python vex_bomlink_check.py sbom.cdx.json vex.cdx.json
```

Exit code 0 when every reference is valid, 1 otherwise, so it can run in a CI pipeline.

Example output:

```
SBOM 3f2a8c1e-5b7d-4e9a-9c21-0d6b8e4f7a10 version 1 : 1 composants
[ERREUR] CVE-0000-0001 : reference locale, pas de BOM-Link : mbedtls@3.6.0
[ERREUR] CVE-0000-0002 : version 2 au lieu de 1
2 erreur(s).
```

Requires Python 3, no external dependency.

## Licence

MIT. Maintained by TechnoPont (technopont.fr).
