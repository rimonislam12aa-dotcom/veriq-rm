import {
  extractCanonicalDoi,
  extractDomain,
  isValidPublicHttpUrl,
  type RawRetrievedCandidate,
  type RetrievalChannel,
} from '../../searchQuality.js';
import { evaluateSourceReliability } from '../../sourceReliability.js';
import { generateUuidV7 } from '../idGenerator.js';
import type { EvidenceProviderId, NormalizedEvidence } from './types.js';

export function mapChannelToProviderId(channel: RetrievalChannel): EvidenceProviderId {
  switch (channel) {
    case 'OpenAlex':
      return 'openalex';
    case 'CrossRef':
      return 'crossref';
    case 'World Bank':
      return 'world_bank';
    case 'PubMed':
      return 'pubmed';
    case 'DOAJ':
      return 'doaj';
    case 'BD Government RSS':
    case 'International Org RSS':
      return 'government_rss';
    case 'Google News RSS':
    case 'Google Search Grounding':
      return 'google_news';
    case 'Wikipedia':
      return 'wikipedia';
    case 'Crawler Corpus':
      return 'crawler_corpus';
    default:
      return 'google_news';
  }
}

export function detectTextLanguage(text: string): NormalizedEvidence['language'] {
  if (!text || !text.trim()) return 'unknown';
  const banglaChars = (text.match(/[\u0980-\u09FF]/g) ?? []).length;
  const latinChars = (text.match(/[A-Za-z]/g) ?? []).length;
  if (banglaChars === 0 && latinChars === 0) return 'unknown';
  if (banglaChars > 0 && latinChars > 0) {
    const ratio = banglaChars / (banglaChars + latinChars);
    if (ratio >= 0.2 && ratio <= 0.8) return 'mixed';
    return ratio > 0.8 ? 'bn' : 'en';
  }
  return banglaChars > 0 ? 'bn' : 'en';
}

function extractCorrectionNoticeFlag(title: string, text: string, note?: string | null): boolean {
  const combined = `${title} ${text} ${note ?? ''}`;
  return /\b(corrigendum|erratum|correction notice|retracted|retraction notice|withdrawn)\b/i.test(
    combined
  );
}

function extractSupportingReferenceCount(text: string): number | null {
  const match = text.match(/\b(\d{1,4})\s+(?:references|citations|cited works|studies reviewed)\b/i);
  if (!match) return null;
  const count = Number(match[1]);
  return Number.isFinite(count) && count >= 0 && count <= 10_000 ? count : null;
}

function sanitizePublicationDate(rawDate: string | null | undefined): string | null {
  if (!rawDate || typeof rawDate !== 'string') return null;
  const trimmed = rawDate.trim();
  if (!trimmed) return null;
  // Accept YYYY, YYYY-MM, YYYY-M, YYYY-MM-DD, or ISO string prefix
  if (/^(19\d{2}|20\d{2})(?:-\d{1,2}(?:-\d{1,2})?)?$/.test(trimmed)) {
    const parts = trimmed.split('-');
    if (parts.length === 1) return parts[0];
    const year = parts[0];
    const month = parts[1].padStart(2, '0');
    if (parts.length === 2) return `${year}-${month}`;
    const day = parts[2].padStart(2, '0');
    return `${year}-${month}-${day}`;
  }
  const parsed = new Date(trimmed);
  if (!Number.isNaN(parsed.getTime())) {
    const yr = parsed.getUTCFullYear();
    if (yr >= 1900 && yr <= 2100) {
      return parsed.toISOString().slice(0, 10);
    }
  }
  return null;
}

/**
 * Normalizes a raw retrieved candidate from any provider into a strictly provenance-tracked
 * NormalizedEvidence record.
 * - Strictly rejects invalid/non-public URLs (returns null rather than fabricating a URL).
 * - Never fabricates DOIs, authors, publishers, or publication dates.
 * - Preserves original source URL, title, excerpt, and retrieval timestamp.
 */
export function normalizeEvidenceCandidate(
  candidate: RawRetrievedCandidate,
  index: number,
  options?: {
    queryExecuted?: string | null;
    retrievedAt?: string;
    id?: string;
  }
): NormalizedEvidence | null {
  if (!candidate || typeof candidate.url !== 'string' || !isValidPublicHttpUrl(candidate.url)) {
    return null;
  }
  const cleanTitle = (candidate.originalTitle ?? '').replace(/\s+/g, ' ').trim();
  if (!cleanTitle) {
    return null;
  }

  const retrievedAt = options?.retrievedAt ?? new Date().toISOString();
  const provider = mapChannelToProviderId(candidate.channel);
  const domain = extractDomain(candidate.url, candidate.domain || 'unknown');
  const doi = extractCanonicalDoi(candidate.url, candidate.doi, candidate.extractedText);
  const excerpt = (candidate.extractedText ?? '').replace(/\s+/g, ' ').trim().slice(0, 1200);
  const isInternalCorpus = Boolean(candidate.corpusMetadata?.isInternalCorpus);

  // Never convert crawler fetchedAt into publicationDate!
  const publicationDate = sanitizePublicationDate(candidate.publicationDate);

  const reliability = evaluateSourceReliability({
    url: candidate.url,
    domain,
    channel: candidate.channel,
    categoryHint: candidate.categoryHint,
    originalTitle: cleanTitle,
    extractedText: excerpt,
    publisher: candidate.publisher,
    doi,
    hasAbstract: candidate.hasAbstract,
    workType: candidate.workType ?? candidate.publicationType,
    isRetracted: candidate.isRetracted,
    verificationStatus: candidate.verificationStatus,
    verificationNote: candidate.verificationNote,
    isInternalCorpus,
    corpusContentDepth: candidate.corpusMetadata?.contentDepth,
  });

  const authors = Array.from(
    new Set(
      (candidate.authors ?? candidate.corpusMetadata?.authors ?? [])
        .map((a) => (typeof a === 'string' ? a.replace(/\s+/g, ' ').trim() : ''))
        .filter(Boolean)
    )
  ).slice(0, 12);

  const documentType =
    candidate.publicationType?.trim() ||
    candidate.workType?.trim() ||
    (isInternalCorpus ? candidate.corpusMetadata?.contentFormat : null) ||
    reliability.studyType;

  const isRetracted =
    Boolean(candidate.isRetracted) ||
    /\bretract(?:ed|ion)\b/i.test(candidate.verificationNote ?? '') ||
    /\bretracted:\s/i.test(cleanTitle);

  const hasCorrectionNotice = extractCorrectionNoticeFlag(
    cleanTitle,
    excerpt,
    candidate.verificationNote
  );

  return {
    id: options?.id ?? generateUuidV7(),
    sourceRefId: `S${index + 1}`,
    provider,
    channel: candidate.channel,
    title: cleanTitle,
    publisher: candidate.publisher?.trim() || null,
    authors,
    publicationDate,
    url: candidate.url.trim(),
    domain,
    doi: doi ?? null,
    documentType,
    categoryHint: candidate.categoryHint,
    language: detectTextLanguage(`${cleanTitle} ${excerpt}`),
    retrievedAt,
    excerpt,
    contentAccessLevel: candidate.contentAccessLevel ?? reliability.contentAccessLevel,
    evidenceNature: candidate.evidenceNature ?? reliability.evidenceNature,
    studyType: candidate.studyType ?? reliability.studyType,
    verificationStatus: candidate.verificationStatus ?? reliability.verificationStatus,
    verificationNote: candidate.verificationNote ?? null,
    isRetracted,
    hasCorrectionNotice,
    supportingReferencesCount: extractSupportingReferenceCount(excerpt),
    citationCount: typeof candidate.citationCount === 'number' ? candidate.citationCount : null,
    provenance: {
      provider,
      retrievalChannel: candidate.channel,
      retrievedAt,
      queryExecuted: options?.queryExecuted ?? null,
      originalUrl: candidate.url.trim(),
      isInternalCorpus,
      corpusDocumentId: candidate.corpusMetadata?.documentId ?? null,
      corpusFetchedAt: candidate.corpusMetadata?.fetchedAt ?? null,
      doiVerificationNote: candidate.verificationNote ?? null,
    },
    rawReliabilityTier: candidate.reliabilityTier ?? reliability.reliabilityTier,
    rawLimitations: [...(candidate.limitations ?? []), ...reliability.warnings].filter(
      (v, i, arr) => Boolean(v) && arr.indexOf(v) === i
    ),
  };
}

export function normalizeEvidenceBatch(
  candidates: RawRetrievedCandidate[],
  options?: {
    queryExecuted?: string | null;
    retrievedAt?: string;
  }
): NormalizedEvidence[] {
  const retrievedAt = options?.retrievedAt ?? new Date().toISOString();
  const normalized: NormalizedEvidence[] = [];
  for (const candidate of candidates) {
    const item = normalizeEvidenceCandidate(candidate, normalized.length, {
      queryExecuted: options?.queryExecuted,
      retrievedAt,
    });
    if (item) {
      normalized.push(item);
    }
  }
  return normalized;
}
