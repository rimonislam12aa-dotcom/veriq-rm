import type { HistoryEntry, InvestigationReport, Language, WebSearchResponse } from '../types/veriq';

const HISTORY_KEY = 'veriq_local_history_v1';
const LANGUAGE_KEY = 'veriq_ui_language_v1';
const LEGACY_MIGRATION_KEY = 'veriq_history_migration_v1';
const PENDING_IDS_KEY = 'veriq_pending_history_ids_v1';
const MAX_HISTORY_ITEMS = 15;

export function loadSavedLanguage(): Language {
  try {
    const val = localStorage.getItem(LANGUAGE_KEY);
    if (val === 'bn' || val === 'en') return val;
  } catch {
    // ignore storage errors
  }
  return 'bn'; // Default language: Bangla
}

export function saveUiLanguage(lang: Language): void {
  try {
    localStorage.setItem(LANGUAGE_KEY, lang);
  } catch {
    // ignore
  }
}

export function loadHistory(): HistoryEntry[] {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as HistoryEntry[]) : [];
  } catch {
    return [];
  }
}

export function saveInvestigationToHistory(report: InvestigationReport): HistoryEntry[] {
  const entry: HistoryEntry = {
    id: report.id,
    type: 'investigation',
    query: report.query,
    language: report.reportLanguage,
    createdAt: report.createdAt,
    assessment: report.assessment,
    sourceCount: report.sections.sourceAnalysis.length,
    report,
  };
  const existing = loadHistory().filter((item) => item.id !== entry.id);
  const updated = [entry, ...existing].slice(0, MAX_HISTORY_ITEMS);
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(updated));
  } catch {
    // If quota exceeded, trim older entries
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(updated.slice(0, 5)));
    } catch {
      // ignore
    }
  }
  return updated;
}

export function saveSearchToHistory(searchResult: WebSearchResponse): HistoryEntry[] {
  const entry: HistoryEntry = {
    id: searchResult.id,
    type: 'search',
    query: searchResult.query,
    language: searchResult.responseLanguage,
    createdAt: searchResult.createdAt,
    sourceCount: searchResult.sources.length,
    searchResult,
  };
  const existing = loadHistory().filter((item) => item.id !== entry.id);
  const updated = [entry, ...existing].slice(0, MAX_HISTORY_ITEMS);
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(updated));
  } catch {
    // ignore
  }
  return updated;
}

export function clearAllHistory(): HistoryEntry[] {
  try {
    localStorage.removeItem(HISTORY_KEY);
  } catch {
    // ignore
  }
  return [];
}

export function removeHistoryItem(entryId: string): HistoryEntry[] {
  const updated = loadHistory().filter((item) => item.id !== entryId);
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(updated));
  } catch {
    // ignore
  }
  return updated;
}

export function replaceLocalHistory(entries: HistoryEntry[]): HistoryEntry[] {
  const bounded = entries.slice(0, MAX_HISTORY_ITEMS);
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(bounded));
  } catch {
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(bounded.slice(0, 5)));
    } catch {
      // ignore
    }
  }
  return bounded;
}

export function loadLegacyMigrationDone(): boolean {
  try {
    return localStorage.getItem(LEGACY_MIGRATION_KEY) === 'done';
  } catch {
    return false;
  }
}

export function markLegacyMigrationDone(): void {
  try {
    localStorage.setItem(LEGACY_MIGRATION_KEY, 'done');
  } catch {
    // ignore storage errors
  }
}

export function resetLegacyMigrationFlag(): void {
  try {
    localStorage.removeItem(LEGACY_MIGRATION_KEY);
  } catch {
    // ignore storage errors
  }
}

export function loadPendingHistoryIds(): string[] {
  try {
    const raw = localStorage.getItem(PENDING_IDS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
      : [];
  } catch {
    return [];
  }
}

export function addPendingHistoryId(entryId: string): string[] {
  const trimmed = entryId.trim();
  if (!trimmed) return loadPendingHistoryIds();
  const next = Array.from(new Set([trimmed, ...loadPendingHistoryIds()])).slice(0, 50);
  try {
    localStorage.setItem(PENDING_IDS_KEY, JSON.stringify(next));
  } catch {
    // ignore storage errors
  }
  return next;
}

export function removePendingHistoryId(entryId: string): string[] {
  const next = loadPendingHistoryIds().filter((id) => id !== entryId);
  try {
    if (next.length === 0) {
      localStorage.removeItem(PENDING_IDS_KEY);
    } else {
      localStorage.setItem(PENDING_IDS_KEY, JSON.stringify(next));
    }
  } catch {
    // ignore storage errors
  }
  return next;
}

export function clearPendingHistoryIds(): void {
  try {
    localStorage.removeItem(PENDING_IDS_KEY);
  } catch {
    // ignore storage errors
  }
}

export function formatReportAsMarkdown(report: InvestigationReport): string {
  const lines: string[] = [
    `# VERIQ Evidence Investigation Report`,
    `**Query:** ${report.query}`,
    `**Assessment:** ${report.assessment}${
      report.evidenceClassification ? ` (${report.evidenceClassification})` : ''
    }`,
    `**Rationale:** ${report.assessmentRationale}`,
    `**Date:** ${new Date(report.createdAt).toISOString()}`,
    '',
    `## Section A: Direct Answer`,
    report.sections.directAnswer,
    '',
    `## Section B: Supporting Evidence`,
    ...report.sections.supportingEvidence.map(
      (e, i) =>
        `${i + 1}. **${e.claim}** [${e.sourceIds.join(', ')}]${
          e.directness ? ` (${e.directness})` : ''
        }\n   - Source Finding: ${e.sourceFinding}\n   - Analytical Interpretation: ${e.interpretation}`
    ),
    '',
    `## Section C: Contradicting Evidence & Limitations`,
    ...report.sections.contradictingEvidence.map(
      (e, i) =>
        `${i + 1}. **${e.claim}** [${e.sourceIds.join(', ')}]${
          e.directness ? ` (${e.directness})` : ''
        }\n   - Source Finding: ${e.sourceFinding}\n   - Analytical Interpretation: ${e.interpretation}`
    ),
    '',
    `## Section D: Source Analysis`,
    ...report.sections.sourceAnalysis.map(
      (s) =>
        `- **[${s.id}] ${s.originalTitle}** (${s.publisher || s.domain} | ${s.category}${
          s.publicationDate ? ` | ${s.publicationDate}` : ''
        }${s.doi ? ` | DOI: ${s.doi}` : ''}${
          s.verificationStatus ? ` | ${s.verificationStatus}` : ''
        }${s.contentAccessLevel ? ` | ${s.contentAccessLevel}` : ''})\n  - Finding: ${
          s.relevantFinding
        }\n  - Authority: ${s.authorityAssessment}\n  - URL: ${s.url}`
    ),
    '',
    `## Section E: Evidence Assessment`,
    `- **Strength:** ${report.sections.evidenceAssessment.strength}`,
    `- **Limitations:** ${report.sections.evidenceAssessment.limitations}`,
    `- **Source Independence:** ${report.sections.evidenceAssessment.sourceIndependence}`,
    `- **Agreement & Disagreement:** ${report.sections.evidenceAssessment.agreementAndDisagreement}`,
    `- **Unresolved Questions:** ${report.sections.evidenceAssessment.unresolvedQuestions.join('; ')}`,
    '',
    `## Section F: Final Assessment`,
    report.sections.finalAssessment,
    '',
    `## Section G: References`,
    ...report.sections.sourceAnalysis.map((s) => `[${s.id}] ${s.originalTitle} — ${s.url}`),
  ];
  return lines.join('\n');
}

export function encodeShareableReport(report: InvestigationReport): string | null {
  try {
    const json = JSON.stringify(report);
    const bytes = new TextEncoder().encode(json);
    let binary = '';
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    const base64 = btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    if (base64.length > 14000) {
      return null;
    }
    const url = new URL(window.location.href);
    url.search = '';
    url.hash = `report=${base64}`;
    return url.toString();
  } catch {
    return null;
  }
}

export function decodeShareableReportFromHash(): InvestigationReport | null {
  try {
    const hash = window.location.hash;
    if (!hash.startsWith('#report=')) return null;
    const raw = hash.slice('#report='.length);
    let base64 = raw.replace(/-/g, '+').replace(/_/g, '/');
    while (base64.length % 4) base64 += '=';
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    const json = new TextDecoder().decode(bytes);
    const parsed = JSON.parse(json) as InvestigationReport;
    if (parsed && parsed.query && parsed.sections && parsed.assessment) {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}
