import { SmartTtlCache } from './cache.js';
import { safeServerFetch, type FetchLikeFn } from './robotsCompliance.js';
import {
  computeTitleSimilarity,
  extractCanonicalDoi,
  type RawRetrievedCandidate,
} from './searchQuality.js';
import type { StudyType, VerificationStatus } from '../src/types/veriq.js';

export interface DoiVerificationOutcome {
  doi: string | null;
  status: VerificationStatus;
  note: string;
  verifiedTitle?: string;
  verifiedPublisher?: string;
  verifiedJournal?: string;
  verifiedPublicationDate?: string | null;
  verifiedAuthors?: string[];
  verifiedPublicationType?: string;
  studyTypeHint?: StudyType;
}

const doiMetadataCache = new SmartTtlCache<DoiVerificationOutcome>(200, 6 * 60 * 60 * 1000);

function isValidDoiSyntax(doi: string): boolean {
  return /^10\.\d{4,9}\/[-._;()/:a-z0-9]+$/i.test(doi.trim());
}

function extractYear(dateStr: string | null | undefined): number | null {
  if (!dateStr) return null;
  const m = String(dateStr).match(/\b(19\d{2}|20\d{2})\b/);
  return m ? Number(m[1]) : null;
}

function mapCrossrefTypeToStudyType(rawType?: string): StudyType | undefined {
  const t = (rawType ?? '').toLowerCase();
  if (!t) return undefined;
  if (t.includes('journal-article') || t.includes('proceedings-article')) {
    return 'observational_study';
  }
  if (t.includes('report') || t.includes('standard')) {
    return 'official_statement';
  }
  if (t.includes('dataset')) {
    return 'dataset_indicator';
  }
  return undefined;
}

/**
 * Verifies a single candidate's DOI against authoritative Crossref Works metadata (/works/{doi}).
 * - Never fabricates DOIs or silently overwrites mismatched metadata.
 * - Flags `metadata_mismatch` when Crossref resolves the DOI to a different paper title or mismatched year.
 * - Flags `verification_failed` when the DOI has invalid syntax, does not resolve (404), or is retracted.
 */
export async function verifySourceDoiMetadata(
  candidate: RawRetrievedCandidate,
  options?: {
    fetchImpl?: FetchLikeFn;
    skipDnsCheck?: boolean;
    timeoutMs?: number;
  }
): Promise<DoiVerificationOutcome> {
  const canonicalDoi = extractCanonicalDoi(candidate.url, candidate.doi, candidate.extractedText);
  if (!canonicalDoi) {
    return {
      doi: null,
      status: 'unverified',
      note: 'No DOI attached to source.',
    };
  }

  if (!isValidDoiSyntax(canonicalDoi)) {
    return {
      doi: canonicalDoi,
      status: 'verification_failed',
      note: `Malformed DOI syntax (${canonicalDoi}).`,
    };
  }

  const cacheKey = `${canonicalDoi}:${candidate.originalTitle.toLowerCase().slice(0, 80)}:${
    candidate.publicationDate ?? ''
  }`;
  if (!options?.fetchImpl) {
    const cached = doiMetadataCache.get(cacheKey);
    if (cached) return cached;
  }

  const lookupUrl = `https://api.crossref.org/works/${encodeURIComponent(canonicalDoi)}`;
  const res = await safeServerFetch(lookupUrl, {
    timeoutMs: options?.timeoutMs ?? 4500,
    maxBytes: 512 * 1024,
    fetchImpl: options?.fetchImpl,
    skipDnsCheck: options?.skipDnsCheck,
    enforceRobots: false,
  });

  if (res.blockedReason || res.status === 0 || res.status >= 500 || res.status === 429) {
    return {
      doi: canonicalDoi,
      status: 'unverified',
      note: `DOI registry check unavailable (${res.blockedReason || `HTTP ${res.status}`}); metadata remains unverified.`,
    };
  }

  if (res.status === 404 || res.status === 410) {
    const failedOutcome: DoiVerificationOutcome = {
      doi: canonicalDoi,
      status: 'verification_failed',
      note: `DOI ${canonicalDoi} failed Crossref resolution (HTTP ${res.status}).`,
    };
    if (!options?.fetchImpl) doiMetadataCache.set(cacheKey, failedOutcome);
    return failedOutcome;
  }

  if (!res.ok) {
    return {
      doi: canonicalDoi,
      status: 'unverified',
      note: `DOI registry returned HTTP ${res.status}.`,
    };
  }

  try {
    const payload = JSON.parse(res.bodyText) as {
      message?: {
        DOI?: string;
        title?: string[];
        publisher?: string;
        'container-title'?: string[];
        type?: string;
        author?: Array<{ given?: string; family?: string; name?: string }>;
        issued?: { 'date-parts'?: number[][] };
        published?: { 'date-parts'?: number[][] };
        'update-to'?: Array<{ type?: string }>;
      };
    };

    const msg = payload.message;
    if (!msg || !msg.title?.[0]) {
      return {
        doi: canonicalDoi,
        status: 'verification_failed',
        note: `Crossref record for ${canonicalDoi} is missing authoritative title metadata.`,
      };
    }

    const isRetracted = (msg['update-to'] ?? []).some((u) =>
      /retract/i.test(u.type ?? '')
    );
    if (isRetracted) {
      const retractedOutcome: DoiVerificationOutcome = {
        doi: canonicalDoi,
        status: 'verification_failed',
        note: `DOI ${canonicalDoi} carries a Crossref retraction notice.`,
        verifiedTitle: msg.title[0],
        verifiedPublisher: msg.publisher,
      };
      if (!options?.fetchImpl) doiMetadataCache.set(cacheKey, retractedOutcome);
      return retractedOutcome;
    }

    const verifiedTitle = msg.title[0].trim();
    const verifiedJournal = msg['container-title']?.[0]?.trim();
    const verifiedPublisher = msg.publisher?.trim();
    const dateParts = msg.issued?.['date-parts']?.[0] ?? msg.published?.['date-parts']?.[0];
    const verifiedPublicationDate = dateParts ? dateParts.join('-') : null;
    const verifiedAuthors = (msg.author ?? [])
      .map((a) => [a.given, a.family].filter(Boolean).join(' ').trim() || a.name?.trim() || '')
      .filter(Boolean)
      .slice(0, 8);

    const titleSim = computeTitleSimilarity(candidate.originalTitle, verifiedTitle);
    const titleMatches =
      titleSim.exactNormalized ||
      titleSim.jaccard >= 0.55 ||
      titleSim.overlap >= 0.72;

    const claimedYear = extractYear(candidate.publicationDate);
    const verifiedYear = extractYear(verifiedPublicationDate);
    const yearMismatch =
      claimedYear !== null &&
      verifiedYear !== null &&
      Math.abs(claimedYear - verifiedYear) >= 2;

    if (!titleMatches || yearMismatch) {
      const mismatchReason = !titleMatches
        ? `Title mismatch against Crossref record ("${verifiedTitle}").`
        : `Publication year mismatch (claimed ${claimedYear}, Crossref ${verifiedYear}).`;
      const mismatchOutcome: DoiVerificationOutcome = {
        doi: canonicalDoi,
        status: 'metadata_mismatch',
        note: mismatchReason,
        verifiedTitle,
        verifiedPublisher,
        verifiedJournal,
        verifiedPublicationDate,
        verifiedAuthors: verifiedAuthors.length > 0 ? verifiedAuthors : undefined,
        verifiedPublicationType: msg.type,
        studyTypeHint: mapCrossrefTypeToStudyType(msg.type),
      };
      if (!options?.fetchImpl) doiMetadataCache.set(cacheKey, mismatchOutcome);
      return mismatchOutcome;
    }

    const okOutcome: DoiVerificationOutcome = {
      doi: canonicalDoi,
      status: 'verified_metadata',
      note: `Verified via Crossref registry (${verifiedJournal || verifiedPublisher || canonicalDoi}).`,
      verifiedTitle,
      verifiedPublisher,
      verifiedJournal,
      verifiedPublicationDate,
      verifiedAuthors: verifiedAuthors.length > 0 ? verifiedAuthors : undefined,
      verifiedPublicationType: msg.type,
      studyTypeHint: mapCrossrefTypeToStudyType(msg.type),
    };
    if (!options?.fetchImpl) doiMetadataCache.set(cacheKey, okOutcome);
    return okOutcome;
  } catch {
    return {
      doi: canonicalDoi,
      status: 'unverified',
      note: 'Unable to parse Crossref verification payload.',
    };
  }
}

/**
 * Verifies a bounded batch of DOI-bearing sources concurrently and enriches metadata non-destructively
 * (preserves original claimed metadata when conflicts occur so discrepancies remain transparent).
 */
export async function verifySourcesMetadataBatch(
  candidates: RawRetrievedCandidate[],
  options?: {
    fetchImpl?: FetchLikeFn;
    skipDnsCheck?: boolean;
    maxLookups?: number;
  }
): Promise<RawRetrievedCandidate[]> {
  const maxLookups = options?.maxLookups ?? 8;
  let lookupsUsed = 0;

  return Promise.all(
    candidates.map(async (c) => {
      const doi = extractCanonicalDoi(c.url, c.doi, c.extractedText);
      if (!doi || lookupsUsed >= maxLookups) {
        return c;
      }
      lookupsUsed++;

      const outcome = await verifySourceDoiMetadata(c, {
        fetchImpl: options?.fetchImpl,
        skipDnsCheck: options?.skipDnsCheck,
      });

      const mergedAuthors =
        c.authors && c.authors.length > 0 ? c.authors : outcome.verifiedAuthors;

      return {
        ...c,
        doi: outcome.doi ?? c.doi,
        verificationStatus: outcome.status,
        verificationNote: outcome.note,
        authors: mergedAuthors,
        publicationType: c.publicationType || outcome.verifiedPublicationType,
        // Fill publisher or date ONLY when currently missing; NEVER overwrite conflicting values
        publisher:
          c.publisher && outcome.status !== 'verified_metadata'
            ? c.publisher
            : c.publisher || outcome.verifiedJournal || outcome.verifiedPublisher,
        publicationDate:
          c.publicationDate ??
          (outcome.status === 'verified_metadata' ? outcome.verifiedPublicationDate ?? null : null),
      };
    })
  );
}
