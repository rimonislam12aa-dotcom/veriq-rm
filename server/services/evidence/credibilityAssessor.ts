import { evaluateSourceReliability } from '../../sourceReliability.js';
import type {
  CredibilityBand,
  ExtractedClaim,
  NormalizedEvidence,
  SourceCredibilityAssessment,
  SourceCredibilityDimension,
} from './types.js';

function extractYear(dateStr: string | null | undefined): number | null {
  if (!dateStr) return null;
  const match = dateStr.match(/\b(19\d{2}|20\d{2})\b/);
  return match ? Number(match[1]) : null;
}

function bandFromScore(score: number): CredibilityBand {
  if (score >= 78) return 'high';
  if (score >= 60) return 'moderate';
  if (score >= 42) return 'limited';
  if (score >= 25) return 'low';
  return 'very_low';
}

function hasVerifiedAuthoritativeMetadata(ev: NormalizedEvidence): boolean {
  return ev.verificationStatus === 'verified_metadata' && !ev.isRetracted;
}

function isPreprintOrUnreviewed(ev: NormalizedEvidence): boolean {
  const combined = `${ev.title} ${ev.documentType} ${ev.excerpt} ${ev.domain}`.toLowerCase();
  return /\b(preprint|not peer-reviewed|working paper|arxiv|medrxiv|biorxiv|ssrn|discussion paper)\b/.test(
    combined
  );
}

/**
 * Transparent, non-popularity-driven source credibility assessor.
 *
 * Explicit safeguards:
 * - Never treats search ranking or citation count alone as proof of credibility.
 * - Never automatically grants 'high' credibility solely because a source is academic or governmental
 *   (requires verification status, non-retraction, substantive content access, and attribution checks).
 * - Flags retractions, metadata mismatches, preprints, missing authors, and snippet-only access.
 */
export function assessSourceCredibility(
  evidence: NormalizedEvidence,
  claim?: ExtractedClaim,
  referenceYear = new Date().getUTCFullYear()
): SourceCredibilityAssessment {
  const warnings: string[] = [...evidence.rawLimitations];
  const limitations: string[] = [];

  const rel = evaluateSourceReliability({
    url: evidence.url,
    domain: evidence.domain,
    channel: evidence.channel,
    categoryHint: evidence.categoryHint,
    originalTitle: evidence.title,
    extractedText: evidence.excerpt,
    publisher: evidence.publisher ?? undefined,
    doi: evidence.doi,
    hasAbstract: evidence.excerpt.length >= 80,
    workType: evidence.documentType,
    isRetracted: evidence.isRetracted,
    verificationStatus: evidence.verificationStatus,
    verificationNote: evidence.verificationNote ?? undefined,
    isInternalCorpus: evidence.provenance.isInternalCorpus,
    corpusContentDepth: evidence.contentAccessLevel === 'Full Text Reviewed' ? 'full_text' : 'snippet',
  });

  const preprint = isPreprintOrUnreviewed(evidence);
  const metaVerified = hasVerifiedAuthoritativeMetadata(evidence);
  const pubYear = extractYear(evidence.publicationDate);

  // 1. Publisher Identity (never auto-trust academic/gov solely by label!)
  let publisherRating: CredibilityBand = 'limited';
  let publisherDetail = '';
  if (rel.isLowCredibilityHost) {
    publisherRating = 'very_low';
    publisherDetail = `Domain "${evidence.domain}" is a user-generated, blog, or social media platform without institutional editorial verification.`;
  } else if (rel.hasPredatoryOrUnverifiableCue) {
    publisherRating = 'low';
    publisherDetail = `Publisher "${evidence.publisher ?? evidence.domain}" exhibits predatory or unverified publication cues.`;
  } else if (!evidence.publisher) {
    publisherRating = 'low';
    publisherDetail = `No named publisher identified for domain "${evidence.domain}".`;
    limitations.push('Missing explicit publisher attribution.');
  } else if (
    evidence.categoryHint === 'Government & Official' ||
    evidence.categoryHint === 'International Organization'
  ) {
    // Do NOT auto-grant 'high' purely for being government or official — require corroboration/depth
    if (evidence.contentAccessLevel === 'Full Text Reviewed' || evidence.contentAccessLevel === 'Abstract Reviewed') {
      publisherRating = 'moderate';
      publisherDetail = `Identified institutional publisher "${evidence.publisher}". Institutional origin alone does not prove factual neutrality; claims still require cross-checking.`;
    } else {
      publisherRating = 'limited';
      publisherDetail = `Identified institutional publisher "${evidence.publisher}", but only limited snippet/metadata was retrieved.`;
    }
  } else if (evidence.categoryHint === 'Academic & Scientific') {
    if (metaVerified && !preprint && !rel.hasPredatoryOrUnverifiableCue) {
      publisherRating = 'high';
      publisherDetail = `Academic publisher "${evidence.publisher}" passed authoritative Crossref DOI metadata verification.`;
    } else if (preprint) {
      publisherRating = 'limited';
      publisherDetail = `Academic preprint or working paper venue ("${evidence.publisher}"); not confirmed peer-reviewed.`;
    } else {
      publisherRating = 'moderate';
      publisherDetail = `Academic venue "${evidence.publisher}" — metadata not independently verified via registry; academic label alone is not treated as proof of credibility.`;
    }
  } else if (evidence.provider === 'wikipedia') {
    publisherRating = 'limited';
    publisherDetail = 'Community-edited encyclopedia; useful for background context, not primary verification.';
  } else if (evidence.categoryHint === 'Reputable Journalism') {
    publisherRating = rel.reliabilityScore >= 65 ? 'moderate' : 'limited';
    publisherDetail =
      rel.reliabilityScore >= 65
        ? `Recognized news outlet "${evidence.publisher}" (secondary reporting).`
        : `News outlet "${evidence.publisher}" outside pre-vetted institutional journalism list.`;
  } else {
    publisherRating = 'low';
    publisherDetail = `General web publisher "${evidence.publisher}" with unverified editorial standards.`;
  }

  // 2. Primary vs Secondary Source
  let sourceTypeRating: CredibilityBand = 'limited';
  let sourceTypeDetail = '';
  if (evidence.evidenceNature === 'official_dataset') {
    sourceTypeRating = 'high';
    sourceTypeDetail = 'Primary official statistical dataset or structured indicator.';
  } else if (evidence.evidenceNature === 'primary_evidence' && !preprint) {
    sourceTypeRating = metaVerified ? 'high' : 'moderate';
    sourceTypeDetail = metaVerified
      ? `Primary study/document (${evidence.studyType}) with verified registry metadata.`
      : `Primary study/document (${evidence.studyType}), registry metadata unverified.`;
  } else if (evidence.evidenceNature === 'indexed_archive') {
    sourceTypeRating = 'limited';
    sourceTypeDetail = 'Internal crawler corpus archive — treated as indexed archive pending external corroboration.';
  } else if (evidence.evidenceNature === 'encyclopedic_reference') {
    sourceTypeRating = 'low';
    sourceTypeDetail = 'Tertiary encyclopedic summary (not primary evidence).';
  } else {
    sourceTypeRating = 'moderate';
    sourceTypeDetail = `Secondary reporting or synthesis (${evidence.studyType}).`;
  }

  // 3. Editorial & Peer-Review Processes
  let editorialRating: SourceCredibilityDimension['rating'] = 'unverified';
  let editorialDetail = '';
  if (evidence.isRetracted) {
    editorialRating = 'retracted';
    editorialDetail = 'Work is flagged as retracted — editorial oversight invalidated its findings.';
  } else if (metaVerified && evidence.categoryHint === 'Academic & Scientific' && !preprint && !rel.hasPredatoryOrUnverifiableCue) {
    editorialRating = 'high';
    editorialDetail = 'Journal publication with Crossref-verified metadata indicating formal editorial/peer-review channel.';
  } else if (evidence.categoryHint === 'Academic & Scientific' && !preprint) {
    editorialRating = 'moderate';
    editorialDetail = 'Claimed academic channel, but peer-review status cannot be independently confirmed from metadata alone.';
  } else if (preprint) {
    editorialRating = 'low';
    editorialDetail = 'Preprint/working paper — has not completed independent peer review.';
  } else if (
    evidence.categoryHint === 'Government & Official' ||
    evidence.categoryHint === 'International Organization'
  ) {
    editorialRating = 'moderate';
    editorialDetail = 'Institutional release; reflects official publication process rather than independent external peer review.';
  } else if (evidence.categoryHint === 'Reputable Journalism') {
    editorialRating = rel.reliabilityScore >= 65 ? 'moderate' : 'limited';
    editorialDetail = 'Journalistic editorial oversight assumed only where outlet standards are documented; not peer-reviewed research.';
  } else if (evidence.provider === 'wikipedia') {
    editorialRating = 'low';
    editorialDetail = 'Community-edited platform with variable review rigor.';
  } else {
    editorialRating = 'very_low';
    editorialDetail = 'No verifiable editorial or peer-review process documented.';
  }

  // 4. Publication Recency (contextualized against claim temporal context)
  let recencyRating: SourceCredibilityDimension['rating'] = 'unverified';
  let recencyDetail = '';
  if (pubYear === null) {
    recencyRating = 'low';
    recencyDetail = 'No verifiable publication date available; recency cannot be assessed.';
    limitations.push('Missing publication date reduces temporal reliability.');
  } else {
    const claimYears = claim?.temporalContext.years ?? [];
    const age = Math.max(0, referenceYear - pubYear);
    if (claimYears.length > 0 && claimYears.every((y) => y < referenceYear - 2)) {
      const targetYear = Math.max(...claimYears);
      const diff = Math.abs(pubYear - targetYear);
      recencyRating = diff <= 2 ? 'high' : diff <= 5 ? 'moderate' : 'limited';
      recencyDetail = `Published in ${pubYear} relative to historical claim target (${targetYear}).`;
    } else if (age <= 2) {
      recencyRating = 'high';
      recencyDetail = `Recent publication (${pubYear}, ${age} year(s) old).`;
    } else if (age <= 5) {
      recencyRating = 'moderate';
      recencyDetail = `Moderately recent (${pubYear}, ${age} year(s) old).`;
    } else if (age <= 10) {
      recencyRating = 'limited';
      recencyDetail = `Older source (${pubYear}, ${age} year(s) old); newer data may supersede it.`;
      warnings.push(`Source published in ${pubYear} may be outdated for current claims.`);
    } else {
      recencyRating = 'low';
      recencyDetail = `Historical publication (${pubYear}, ${age} year(s) old); verify whether findings remain current.`;
    }
  }

  // 5. Author Attribution
  let authorRating: CredibilityBand = 'low';
  let authorDetail = '';
  if (evidence.authors.length >= 2) {
    authorRating = 'high';
    authorDetail = `${evidence.authors.length} named authors attributed.`;
  } else if (evidence.authors.length === 1) {
    authorRating = 'moderate';
    authorDetail = `Single named author attributed (${evidence.authors[0]}).`;
  } else if (
    evidence.evidenceNature === 'official_dataset' ||
    evidence.categoryHint === 'Government & Official' ||
    evidence.categoryHint === 'International Organization'
  ) {
    authorRating = 'moderate';
    authorDetail = `Institutional authorship attributed (${evidence.publisher ?? evidence.domain}); no individual authors listed.`;
  } else {
    authorRating = 'low';
    authorDetail = 'No individual author attribution provided in retrieved metadata.';
    limitations.push('Author attribution missing.');
  }

  // 6. Supporting References (NOTE: citationCount is NEVER treated as proof of truth!)
  let refsRating: CredibilityBand = 'low';
  let refsDetail = '';
  if (evidence.doi && metaVerified) {
    refsRating = 'high';
    refsDetail = `Carries Crossref-verified DOI (${evidence.doi}) enabling bibliographic traceability.`;
  } else if (evidence.doi && evidence.verificationStatus !== 'verification_failed') {
    refsRating = 'moderate';
    refsDetail = `Lists DOI (${evidence.doi}), though registry verification is incomplete.`;
  } else if (evidence.supportingReferencesCount !== null && evidence.supportingReferencesCount > 0) {
    refsRating = 'moderate';
    refsDetail = `Excerpt explicitly notes ${evidence.supportingReferencesCount} reference(s).`;
  } else if (evidence.evidenceNature === 'official_dataset') {
    refsRating = 'moderate';
    refsDetail = 'Linked directly to official dataset/indicator portal URL.';
  } else {
    refsRating = 'low';
    refsDetail =
      'Supporting references are not listed in the retrieved excerpt. Note: search rank and citation counts are not treated as proof of credibility.';
  }

  // 7. Corrections and Retractions
  let correctionsRating: SourceCredibilityDimension['rating'] = 'unverified';
  let correctionsDetail = '';
  if (evidence.isRetracted) {
    correctionsRating = 'retracted';
    correctionsDetail = 'CRITICAL: Source is retracted and must NOT be used as affirmative proof.';
    warnings.push('Retracted publication — excluded from affirmative support.');
  } else if (evidence.verificationStatus === 'metadata_mismatch') {
    correctionsRating = 'low';
    correctionsDetail = 'Bibliographic metadata mismatch detected against Crossref registry.';
  } else if (evidence.verificationStatus === 'verification_failed') {
    correctionsRating = 'very_low';
    correctionsDetail = 'DOI or identifier failed authoritative resolution.';
  } else if (evidence.hasCorrectionNotice) {
    correctionsRating = 'limited';
    correctionsDetail = 'Contains correction, erratum, or corrigendum notice — review updated text carefully.';
    warnings.push('Source references a correction/erratum notice.');
  } else if (metaVerified) {
    correctionsRating = 'high';
    correctionsDetail = 'No retraction notice found during Crossref metadata verification.';
  } else {
    correctionsRating = 'unverified';
    correctionsDetail = 'No retraction/correction registry check completed for this source.';
  }

  // Content access limitation check
  if (
    evidence.contentAccessLevel === 'Snippet Only' ||
    evidence.contentAccessLevel === 'Metadata Only' ||
    evidence.contentAccessLevel === 'Source Unavailable'
  ) {
    limitations.push(`Access depth limited to "${evidence.contentAccessLevel}" — full document was not inspected.`);
  }

  // Transparent composite structural indicator (NOT a calibrated probability)
  const dimensionScore = (r: SourceCredibilityDimension['rating']): number => {
    switch (r) {
      case 'high':
        return 90;
      case 'moderate':
        return 68;
      case 'limited':
        return 46;
      case 'unverified':
        return 40;
      case 'low':
        return 26;
      case 'very_low':
        return 12;
      case 'retracted':
        return 0;
      default:
        return 40;
    }
  };

  let weighted = Math.round(
    dimensionScore(publisherRating) * 0.2 +
      dimensionScore(sourceTypeRating) * 0.2 +
      dimensionScore(editorialRating) * 0.2 +
      dimensionScore(recencyRating) * 0.1 +
      dimensionScore(authorRating) * 0.1 +
      dimensionScore(refsRating) * 0.1 +
      dimensionScore(correctionsRating) * 0.1
  );

  // Strict hard caps for integrity issues
  if (evidence.isRetracted) {
    weighted = Math.min(weighted, 10);
  } else if (evidence.verificationStatus === 'verification_failed') {
    weighted = Math.min(weighted, 28);
  } else if (evidence.verificationStatus === 'metadata_mismatch') {
    weighted = Math.min(weighted, 40);
  }
  if (rel.isLowCredibilityHost) {
    weighted = Math.min(weighted, 24);
  }
  if (evidence.provenance.isInternalCorpus) {
    weighted = Math.min(weighted, 62);
  }
  if (evidence.contentAccessLevel === 'Metadata Only' || evidence.contentAccessLevel === 'Source Unavailable') {
    weighted = Math.min(weighted, 48);
  }
  // Academic / gov without verification or substantive review cannot automatically achieve "high"
  if (!metaVerified && (evidence.categoryHint === 'Academic & Scientific' || evidence.categoryHint === 'Government & Official')) {
    weighted = Math.min(weighted, 74);
  }

  const overallTier = bandFromScore(weighted);
  const rationale = [
    `Assessed as ${overallTier} credibility (heuristic structural indicator ${weighted}/100, not a calibrated probability).`,
    `Source type: ${evidence.evidenceNature}; editorial status: ${editorialRating}; access depth: ${evidence.contentAccessLevel}.`,
    evidence.isRetracted
      ? 'Downgraded due to retraction notice.'
      : evidence.verificationStatus === 'metadata_mismatch' || evidence.verificationStatus === 'verification_failed'
        ? `Downgraded due to metadata verification status (${evidence.verificationStatus}).`
        : '',
  ]
    .filter(Boolean)
    .join(' ');

  return {
    evidenceId: evidence.id,
    sourceRefId: evidence.sourceRefId,
    overallTier,
    structuralIndicator: weighted,
    dimensions: {
      publisherIdentity: {
        factor: 'Publisher Identity',
        rating: publisherRating,
        detail: publisherDetail,
      },
      sourceTypePrimaryVsSecondary: {
        factor: 'Primary vs Secondary Source',
        rating: sourceTypeRating,
        detail: sourceTypeDetail,
      },
      editorialAndPeerReview: {
        factor: 'Editorial & Peer-Review Process',
        rating: editorialRating,
        detail: editorialDetail,
      },
      publicationRecency: {
        factor: 'Publication Recency',
        rating: recencyRating,
        detail: recencyDetail,
      },
      authorAttribution: {
        factor: 'Author Attribution',
        rating: authorRating,
        detail: authorDetail,
      },
      supportingReferences: {
        factor: 'Supporting References',
        rating: refsRating,
        detail: refsDetail,
      },
      correctionsAndRetractions: {
        factor: 'Corrections & Retractions',
        rating: correctionsRating,
        detail: correctionsDetail,
      },
    },
    warnings: Array.from(new Set(warnings)),
    rationale,
    limitations: Array.from(new Set(limitations)),
    doesNotRelyOnPopularityOrRank: true,
    doesNotAutoTrustInstitutionalLabel: true,
  };
}
