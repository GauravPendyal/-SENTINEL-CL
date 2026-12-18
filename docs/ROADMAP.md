# SENTINEL-CL Roadmap

## Completed in v3.0 Overhaul
- Modular FastAPI architecture with Alembic migrations and lifespan management.
- Real multipart upload, magic-byte identification, SHA-256 hashing, and `pefile` static extraction.
- Deterministic heuristic vs. calibrated ML separation (`CalibratedClassifierCV` + SHAP `TreeExplainer`).
- Genuine continual-learning + Conditional GAN generative replay observatory.
- Threat Relationship Graph, Threat Hunting Workbench, Investigation Cases, JSON/PDF Incident Reports, TI & Sandbox adapters, RBAC, rate limiting, and dark-graphite UI.

## Recommended Next Priorities
1. **Real-World Corpus Training Adapter**: Add a CLI/API ingestion script for EMBER / BODMAS / SOREL-20M JSONL/Parquet feature vectors so Mode B and Continual Learning can train on real-world malware telemetry out of the box.
2. **YARA Rule Engine Integration**: Add `yara-python` static rule scanning stage alongside `pefile` and map matches directly to `ExtractedIndicator` and MITRE ATT&CK.
3. **Cryptographic Authenticode Verification**: Integrate `signify` / `osslsigncode` to cryptographically validate PE signer certificates and revocation chains rather than directory presence alone.
4. **PostgreSQL & Async Task Queue**: Introduce Celery/Dramatiq + Redis for long-running continual-learning sweeps and sandbox polling in multi-user deployments.
