#!/usr/bin/env python3
"""Verifie qu'un VEX CycloneDX reference bien les composants d'un SBOM via BOM-Link.
Usage : python vex_bomlink_check.py sbom.cdx.json vex.cdx.json
Code de sortie : 0 si tout est correct, 1 sinon.
Licence : MIT - TechnoPont"""
import json, re, sys

UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
LINK = re.compile(r"^urn:cdx:([^/]+)/(\d+)#(.+)$")

def refs_du_sbom(sbom):
    refs = set()
    def parcourir(comps):
        for c in comps or []:
            if "bom-ref" in c:
                refs.add(c["bom-ref"])
            parcourir(c.get("components"))
    meta = sbom.get("metadata", {}).get("component")
    if meta:
        parcourir([meta])
    parcourir(sbom.get("components"))
    return refs

def main(chemin_sbom, chemin_vex):
    sbom = json.load(open(chemin_sbom, encoding="utf-8"))
    vex = json.load(open(chemin_vex, encoding="utf-8"))
    erreurs = 0
    serie = sbom.get("serialNumber", "")
    version = sbom.get("version", 1)
    uuid = serie[len("urn:uuid:"):] if serie.startswith("urn:uuid:") else ""
    if not UUID.match(uuid):
        print(f"[ERREUR] serialNumber du SBOM absent ou invalide : {serie!r}")
        return 1
    refs = refs_du_sbom(sbom)
    print(f"SBOM {uuid} version {version} : {len(refs)} composants")
    for v in vex.get("vulnerabilities", []):
        vid = v.get("id", "?")
        for a in v.get("affects", []):
            ref = a.get("ref", "")
            m = LINK.match(ref)
            if not m:
                print(f"[ERREUR] {vid} : reference locale, pas de BOM-Link : {ref}")
                erreurs += 1
                continue
            s, ver, bref = m.group(1), int(m.group(2)), m.group(3)
            if s != uuid:
                print(f"[ERREUR] {vid} : numero de serie different du SBOM : {s}")
                erreurs += 1
            elif ver != version:
                print(f"[ERREUR] {vid} : version {ver} au lieu de {version}")
                erreurs += 1
            elif bref not in refs:
                print(f"[ERREUR] {vid} : composant introuvable dans le SBOM : {bref}")
                erreurs += 1
    print("OK : toutes les references sont valides." if erreurs == 0 else f"{erreurs} erreur(s).")
    return 0 if erreurs == 0 else 1

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2]))
