# Limitations

- AD CS: template/CA **ACL-based** ESCs (ESC1/2/3/4/6/7/9) are now assessed from the collected `certtemplates`/`enterprisecas` data. ESC8/ESC11 (HTTP/RPC enrollment **relay**) depend on whether web/RPC enrollment endpoints are reachable, which BloodHound does not record — run Certipy (`certipy find`/`certipy relay`) for those.
- Cross-forest/cross-domain trust abuse is represented structurally (`TrustedBy`/`SameForestTrust` edges) but not specially weighted.
- Only the schema versions produced by current `bloodhound-python`, SharpHound CE and NetExec's bloodhound module (BloodHound CE ingest, `meta.version` 5/6) are handled. Legacy BloodHound 1.x to 3.x on-disk formats are not.
- `--neo4j-uri` mode reads whatever BloodHound already computed. It has been exercised against this tool's own file-ingested data loaded via BloodHound CE, not a from-scratch production domain of 100k+ objects.

See also [what to run separately](methodology.md#what-to-run-separately) for the checks
BloodHound data cannot support.
