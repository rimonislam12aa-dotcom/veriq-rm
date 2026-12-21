VERIQ — ARCHITECTURE BASELINE
Version: 1.0
Baseline date: 2026-12-18
Repository: rimonislam12aa-dotcom/veriq
Baseline branch reviewed: project/governance-baseline-2026-12-18'
1. Evidence Classification
VERIFIED: Directly supported by inspected repository files.
USER-REPORTED: Supplied by the Project Manager; not independently checked in this review.
INFERRED: Reasonable architectural interpretation, not yet fully verified.
PENDING: Requires further inspection or runtime evidence.
BLOCKED: Cannot currently be verified.
2. Current System Overview
Frontend
React 19.
Vite 8.
TypeScript.
Bilingual Bangla and English application.
API client abstraction: src/utils/api.ts.
Status: VERIFIED from package.json and inspected source files.
Backend
Node.js runtime.
Express 4.
TypeScript.
Server entry point: server.ts.
Search engine: server/search.ts.
Investigation engine: server/investigator.ts.
Gemini integration: server/gemini.ts.
Institutional retrieval: server/institutionalSources.ts.
Status: VERIFIED from repository files and dependencies.
AI and Retrieval
Google GenAI SDK.
Search and investigation use separate application modules.
Institutional retrieval includes OpenAlex, Crossref, World Bank, PubMed/NCBI, DOAJ, RSS and other configured sources as described in repository documentation.
Deterministic relevance and source-quality processing exists in the inspected codebase.
Status: VERIFIED at source-code/documentation level; live provider availability and production behavior remain PENDING.
Database
PostgreSQL adapter: server/postgresAdapter.ts.
Shared security utilities: server/security.ts.
Migrations currently present: 001 through 005.
Migration tracking table: public.schema_migrations.
Phase 2.3C migration specification has documented missing authoritative definitions.
Hosting: Neon PostgreSQL — USER-REPORTED.
Database version 18.7 — USER-REPORTED.
Live branch identity and schema state — BLOCKED/PENDING.
Crawler and Corpus
Python crawler directory: crawler/.
Corpus retrieval module: server/corpusRetrieval.ts.
Persistent crawl frontier and worker registry are represented in migrations 001–005.
Status: Repository-level presence VERIFIED; production worker operation PENDING.
Hosting
Backend host: Render — USER-REPORTED.
Backend URL: https://veriq-qtru.onrender.com — USER-REPORTED.
Database host: Neon — USER-REPORTED.
GitHub repository: https://github.com/rimonislam12aa-dotcom/veriq — VERIFIED as the inspected repository.
Deployment health and live service connectivity are not independently verified by this document.
3. Current Architecture Flow
User -> React frontend -> API client -> Express backend -> Search orchestration -> Institutional and other retrieval channels -> Evidence processing and relevance evaluation -> Investigation and synthesis -> Response with source references
Database and corpus services support persistent application capabilities.
This is a high-level logical flow. Exact API routes, transaction boundaries, data ownership, and runtime call graphs require a dedicated architecture audit.
4. Long-Term Target Architecture
Presentation Layer
Responsive bilingual UI.
Accessible search and investigation workflows.
Research history and saved investigations.
API and Application Layer
Versioned API contracts.
Authentication and authorization.
Rate limits and abuse controls.
Request validation and observability.
Retrieval Layer
Provider adapters.
Query planning.
Source discovery.
Retrieval caching.
Deduplication and provenance.
Evidence Layer
Source normalization.
Claim extraction.
Evidence-to-claim relationships.
Supporting and contradicting evidence.
Independence and freshness evaluation.
Verification Layer
Claim assessment.
Confidence calibration.
Uncertainty handling.
Citation and claim consistency checks.
Persistence Layer
PostgreSQL.
Versioned migrations.
Least-privilege roles.
Backup and recovery.
Auditable data lifecycle.
Operations Layer
Structured logs.
Metrics and alerts.
Cost monitoring.
Security monitoring.
Deployment and rollback controls.
5. Architecture Constraints
Do not introduce a new database or queue without a system-wide design review.
Do not duplicate business logic across frontend, API, crawler, and database.
Keep provider-specific logic behind clear adapters.
Preserve source IDs and provenance across Search and Investigation.
Avoid treating syndicated copies as independent evidence.
Separate model-generated interpretation from retrieved source facts.
Never store secrets in frontend bundles or repository files.
Avoid destructive schema changes without tested rollback or recovery strategy.
6. Known Documentation Drift
The inspected repository contains documentation or comments that need reconciliation:
README repository structure describes an older migration range than the currently inspected 001–005 files.
src/utils/api.ts contains a stale Railway reference in a comment; the project hosting baseline is Render.
package.json still uses the generic package name react-example.
These are documentation/metadata cleanup candidates, not immediate production blockers.
7. Major Unknowns
Exact production API route inventory.
Render deployment and environment configuration.
Neon branch identity and live schema.
PostgreSQL 18.7 runtime compatibility.
Exact production role grants and ownership.
Full test coverage and CI status.
Actual search and investigation latency.
Provider availability, quotas, and cost per request.
Backup restoration evidence.
8. Baseline Change Control
This document must be updated when a material architectural change is approved.
Every change must identify:
Previous architecture.
New architecture.
Reason.
Affected components.
Risks.
Tests and evidence.
Rollback or recovery approach.
Approval record.
