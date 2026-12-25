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

## Installation

Requires Python 3, no external dependency. Download `vex_bomlink_check.py`, or clone the repository:

```
git clone https://github.com/technopont/vex-bomlink-check.git
cd vex-bomlink-check
```

## Usage

```
python vex_bomlink_check.py sbom.cdx.json vex.cdx.json
```

Exit codes, so it can run in a CI pipeline:

- `0`: every reference is valid;
- `1`: at least one error (or the SBOM has no valid `serialNumber`);
- `2`: wrong number of arguments.

Messages are printed in French.

## Try it

The `examples` folder holds a fictional SBOM and two VEX documents, all valid against the CycloneDX 1.6 schema.

```
python vex_bomlink_check.py examples/sbom.cdx.json examples/vex-ok.cdx.json
```

```
SBOM 7d3e9b52-1c4a-4f8e-a6b0-2e9f5c13d847 version 1 : 3 composants
OK : toutes les references sont valides.
```

```
python vex_bomlink_check.py examples/sbom.cdx.json examples/vex-errors.cdx.json
```

```
SBOM 7d3e9b52-1c4a-4f8e-a6b0-2e9f5c13d847 version 1 : 3 composants
[ERREUR] CVE-0000-0001 : reference locale, pas de BOM-Link : mbedtls@3.6.0
[ERREUR] CVE-0000-0002 : version 2 au lieu de 1
[ERREUR] CVE-0000-0003 : composant introuvable dans le SBOM : lwip@2.1.3
[ERREUR] CVE-0000-0004 : numero de serie different du SBOM : 00000000-0000-0000-0000-000000000000
4 erreur(s).
```

The four errors are: a local reference instead of a BOM-Link, a wrong SBOM version, a component missing from the SBOM, and a BOM-Link pointing to another SBOM.

## What it does not check

- the validity of either document against the CycloneDX schema (use `cyclonedx validate` for that);
- the analysis itself: states, justifications and whether they are correct;
- XML documents, or a VEX embedded in the SBOM;
- `affects.versions` ranges.

## Licence

MIT. Maintained by TechnoPont (technopont.fr).
