VERIQ — PROJECT CHARTER
Version: 1.0
Date: 2026-12-18
Project: VERIQ
Tagline: SEARCH. INVESTIGATE. VERIFY.
1. Vision
VERIQ will become a trustworthy, bilingual global information platform that helps people search, investigate, evaluate, and verify information using traceable evidence.
Core principle: Evidence before conclusions.
2. Mission
Help users find relevant information.
Investigate claims using multiple independent sources.
Distinguish supporting evidence from contradicting evidence.
Communicate uncertainty honestly.
Preserve source provenance and citation traceability.
Build a useful long-term research experience.
3. Product Principles
Accuracy over speed when accuracy is at risk.
Evidence over unsupported AI-generated conclusions.
Transparency over artificial confidence.
User value over engagement manipulation.
Security and privacy by design.
Maintainable architecture over short-term shortcuts.
Measurable quality over feature count.
4. Product Scope
Core capabilities
Bilingual Bangla and English experience.
Search mode.
Evidence Investigation mode.
Claim verification.
Supporting and contradicting evidence.
Source quality and provenance.
Citation validation.
Saved investigations and research continuity.
Transparent correction and uncertainty handling.
Long-term capabilities
Topic monitoring.
Knowledge graph.
Historical claim comparison.
Personal research library.
Institutional source expansion.
Scalable retrieval and analysis infrastructure.
5. Roles
Project Manager — User
Sets product priorities.
Approves scope and major decisions.
Approves production-impacting changes.
Reviews milestones and release readiness.
AI Technical Lead — ChatGPT
Provides architecture and implementation planning.
Reviews code and technical risks.
Prepares implementation prompts and test plans.
Maintains decision consistency within available project context.
Must distinguish verified facts from assumptions and blockers.
Google AI Studio
Assists with code implementation under explicit task boundaries.
Must not independently expand scope or perform unapproved production changes.
6. Engineering Rules
Review system-wide impact before modifying backend, API, or database behavior.
Never invent missing schema or historical specifications.
Never expose secrets in code, logs, prompts, or repository files.
Database changes require backup, test validation, approval, and rollback planning.
Production changes require explicit Project Manager authorization.
Every important change must have evidence-based tests.
A blocked test must be recorded as BLOCKED, not PASS.
Existing PASS results should not be repeated without a reason.
7. Quality Standards
Every factual conclusion should be traceable to evidence.
Citations must resolve to the cited source.
Contradicting evidence must not be silently discarded.
Uncertainty must be communicated.
Source independence and syndication must be considered.
User data must be handled with privacy and security controls.
8. Release Policy
No public release is approved solely because the application builds.
Release approval requires:
Functional tests.
Security review.
Evidence and citation quality evaluation.
Database migration validation.
Operational monitoring.
Backup and recovery readiness.
Cost and rate-limit review.
Project Manager approval.
9. Current Governance Status
Current project phase: Phase 0 — Governance and Database Safety.
Current release decision: NO-GO.
This charter defines project policy. It does not authorize database migrations or production modifications.
