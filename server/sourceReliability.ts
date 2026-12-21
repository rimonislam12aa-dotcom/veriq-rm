import type {
  AssessmentLabel,
  ContentAccessLevel,
  EvidenceClassification,
  EvidenceNature,
  ReliabilityTier,
  SourceCategory,
  StudyType,
  VerificationStatus,
  VerifiedSource,
} from '../src/types/veriq.js';

export interface SourceReliabilityInput {
  url: string;
  domain: string;
  channel: string;
  categoryHint: SourceCategory;
  originalTitle: string;
  extractedText: string;
  publisher?: string;
  doi?: string | null;
  hasAbstract?: boolean;
  workType?: string;
  isRetracted?: boolean;
  verificationStatus?: VerificationStatus;
  verificationNote?: string;
  isInternalCorpus?: boolean;
  corpusContentDepth?: 'full_text' | 'snippet';
}

export interface SourceReliabilityEvaluation {
  reliabilityTier: ReliabilityTier;
  reliabilityScore: number;
  isLowCredibilityHost: boolean;
  hasPredatoryOrUnverifiableCue: boolean;
  evidenceNature: EvidenceNature;
  studyType: StudyType;
  contentAccessLevel: ContentAccessLevel;
  verificationStatus: VerificationStatus;
  warnings: string[];
}

const PRIMARY_INSTITUTIONAL_DOMAINS = [
  '.gov',
  '.gov.bd',
  '.gov.uk',
  '.gov.in',
  '.edu',
  '.ac.uk',
  '.ac.bd',
  'who.int',
  'un.org',
  'undp.org',
  'unicef.org',
  'unep.org',
  'worldbank.org',
  'imf.org',
  'adb.org',
  'irena.org',
  'iea.org',
  'ipcc.ch',
  'fao.org',
  'wto.org',
  'oecd.org',
  'ilo.org',
  'cdc.gov',
  'nih.gov',
  'pubmed.ncbi.nlm.nih.gov',
  'ncbi.nlm.nih.gov',
  'sreda.gov.bd',
  'bb.org.bd',
  'dghs.gov.bd',
  'bbs.gov.bd',
  'icddrb.org',
];

const ESTABLISHED_ACADEMIC_PUBLISHERS = [
  'nature.com',
  'science.org',
  'thelancet.com',
  'nejm.org',
  'bmj.com',
  'jamanetwork.com',
  'sciencedirect.com',
  'springer.com',
  'link.springer.com',
  'wiley.com',
  'onlinelibrary.wiley.com',
  'tandfonline.com',
  'oxfordjournals.org',
  'academic.oup.com',
  'cambridge.org',
  'plos.org',
  'journals.plos.org',
  'ieee.org',
  'ieeexplore.ieee.org',
  'acm.org',
  'arxiv.org',
  'biorxiv.org',
  'medrxiv.org',
  'doaj.org',
  'pnas.org',
  'cell.com',
  'frontiersin.org',
  'mdpi.com',
];

const ESTABLISHED_JOURNALISM_DOMAINS = [
  'reuters.com',
  'apnews.com',
  'bbc.com',
  'bbc.co.uk',
  'aljazeera.com',
  'nytimes.com',
  'washingtonpost.com',
  'theguardian.com',
  'ft.com',
  'economist.com',
  'bloomberg.com',
  'npr.org',
  'pbs.org',
  'dw.com',
  'france24.com',
  'thedailystar.net',
  'prothomalo.com',
  'tbsnews.net',
  'dhakatribune.com',
  'bdnews24.com',
  'jugantor.com',
  'ittefaq.com.bd',
  'samakal.com',
  'newagebd.net',
  'thefinancialexpress.com.bd',
];

const USER_GENERATED_OR_BLOG_DOMAINS = [
  'medium.com',
  'substack.com',
  'blogspot.com',
  'wordpress.com',
  'tumblr.com',
  'reddit.com',
  'quora.com',
  'facebook.com',
  'fb.com',
  'x.com',
  'twitter.com',
  'instagram.com',
  'tiktok.com',
  'youtube.com',
  'youtu.be',
  'linkedin.com',
  'pinterest.com',
];

const PREDATORY_OR_UNVERIFIABLE_CUES = [
  /\binternational journal of innovative\b/i,
  /\bglobal journal of research\b/i,
  /\bworld journal of pharmacy\b/i,
  /\brapid publication journal\b/i,
  /\bpay to publish\b/i,
  /\bpredatory\b/i,
];

function matchesDomainList(domain: string, list: string[]): boolean {
  const lower = domain.toLowerCase().replace(/^www\./, '');
  return list.some((entry) => {
    if (entry.startsWith('.')) {
      return lower.endsWith(entry);
    }
    return lower === entry || lower.endsWith(`.${entry}`);
  });
}

export function classifyStudyType(input: Pick<
  SourceReliabilityInput,
  'originalTitle' | 'extractedText' | 'channel' | 'workType' | 'categoryHint'
>): StudyType {
  const text = `${input.originalTitle} ${input.extractedText}`.toLowerCase();
  const workType = (input.workType ?? '').toLowerCase();

  if (/\bmeta-analysis\b|\bmeta analysis\b|\bpooled analysis\b/.test(text)) {
    return 'meta_analysis';
  }
  if (/\bsystematic review\b|\bcochrane review\b|\bprisma\b/.test(text)) {
    return 'systematic_review';
  }
  if (
    /\brandomized controlled trial\b|\brandomised controlled trial\b|\brct\b|\bclinical trial\b|\bin vitro\b|\bin vivo\b|\bcontrolled experiment\b/.test(
      text
    )
  ) {
    return 'experimental_study';
  }
  if (
    /\bcohort study\b|\bcross-sectional\b|\bcase-control\b|\bobservational study\b|\blongitudinal study\b|\bsurvey\b|\bepidemiolog/.test(
      text
    )
  ) {
    return 'observational_study';
  }
  if (
    /\btheoretical\b|\bsimulation\b|\bmathematical model\b|\blife cycle assessment\b|\blca\b/.test(
      text
    )
  ) {
    return 'theoretical_model';
  }
  if (input.channel === 'World Bank' && /open data|indicator/i.test(input.originalTitle)) {
    return 'dataset_indicator';
  }
  if (
    input.categoryHint === 'Government & Official' ||
    input.categoryHint === 'International Organization' ||
    input.channel === 'BD Government RSS' ||
    input.channel === 'International Org RSS'
  ) {
    return 'official_statement';
  }
  if (input.channel === 'Wikipedia') {
    return 'general_reference';
  }
  if (input.channel === 'Google News RSS' || input.categoryHint === 'Reputable Journalism') {
    return 'news_report';
  }
  if (workType.includes('article') || workType.includes('journal') || input.categoryHint === 'Academic & Scientific') {
    return 'observational_study';
  }
  return 'general_reference';
}

export function determineContentAccessLevel(input: {
  url: string;
  extractedText: string;
  hasAbstract?: boolean;
  isInternalCorpus?: boolean;
  corpusContentDepth?: 'full_text' | 'snippet';
  verificationStatus?: VerificationStatus;
}): ContentAccessLevel {
  if (input.verificationStatus === 'verification_failed') {
    return 'Verification Failed';
  }
  if (!input.extractedText || input.extractedText.trim().length < 24) {
    return 'Source Unavailable';
  }
  if (input.isInternalCorpus) {
    return input.corpusContentDepth === 'full_text' && input.extractedText.length >= 260
      ? 'Full Text Reviewed'
      : 'Snippet Only';
  }
  if (input.url.includes('news.google.com/rss/articles')) {
    return 'Snippet Only';
  }
  if (input.hasAbstract && /Abstract:|Summary:/i.test(input.extractedText)) {
    return 'Abstract Reviewed';
  }
  if (input.extractedText.length >= 160) {
    return 'Abstract Reviewed';
  }
  if (input.extractedText.length >= 60) {
    return 'Snippet Only';
  }
  return 'Metadata Only';
}

export function evaluateSourceReliability(
  input: SourceReliabilityInput
): SourceReliabilityEvaluation {
  const warnings: string[] = [];
  const lowerDomain = (input.domain || '').toLowerCase().replace(/^www\./, '');
  const isUserGeneratedHost = matchesDomainList(lowerDomain, USER_GENERATED_OR_BLOG_DOMAINS);

  const venueAndTitle = `${input.publisher ?? ''} ${input.originalTitle}`;
  const hasPredatoryOrUnverifiableCue =
    PREDATORY_OR_UNVERIFIABLE_CUES.some((re) => re.test(venueAndTitle)) ||
    /\bpreprint\b|\bnot peer-reviewed\b/i.test(`${input.originalTitle} ${input.extractedText}`);

  const verificationStatus: VerificationStatus =
    input.verificationStatus ?? (input.doi ? 'unverified' : 'unverified');

  if (input.isRetracted) {
    warnings.push('Source flagged as retracted in bibliographic records.');
  }
  if (verificationStatus === 'metadata_mismatch') {
    warnings.push(
      input.verificationNote ||
        'DOI or bibliographic metadata conflicts with authoritative Crossref registry records.'
    );
  } else if (verificationStatus === 'verification_failed') {
    warnings.push(
      input.verificationNote || 'DOI failed authoritative resolution or validation.'
    );
  }
  if (hasPredatoryOrUnverifiableCue) {
    warnings.push(
      'Contains preprint or unverified publication cues; DOI registration alone does not establish peer-reviewed validity.'
    );
  }
  if (isUserGeneratedHost) {
    warnings.push('User-generated, blog, or social media platform — low evidentiary reliability.');
  }
  if (input.isInternalCorpus) {
    warnings.push(
      'Retrieved from internal crawler corpus archive; treat as indexed archive pending independent external corroboration.'
    );
  }

  let reliabilityTier: ReliabilityTier = 'priority_4_other';
  let reliabilityScore = 35;

  const isPrimaryGovOrIntl =
    matchesDomainList(lowerDomain, PRIMARY_INSTITUTIONAL_DOMAINS) ||
    input.channel === 'PubMed' ||
    input.channel === 'World Bank' ||
    input.channel === 'BD Government RSS' ||
    input.channel === 'International Org RSS' ||
    input.categoryHint === 'Government & Official' ||
    input.categoryHint === 'International Organization';

  const isAcademicChannel =
    input.channel === 'OpenAlex' ||
    input.channel === 'CrossRef' ||
    input.channel === 'DOAJ' ||
    input.categoryHint === 'Academic & Scientific' ||
    input.categoryHint === 'Policy & Think Tank';

  if (isUserGeneratedHost) {
    reliabilityTier = 'priority_4_other';
    reliabilityScore = 20;
  } else if (isPrimaryGovOrIntl) {
    reliabilityTier = 'priority_1_primary';
    reliabilityScore = verificationStatus === 'verified_metadata' ? 94 : 88;
  } else if (
    isAcademicChannel ||
    matchesDomainList(lowerDomain, ESTABLISHED_ACADEMIC_PUBLISHERS)
  ) {
    if (verificationStatus === 'verified_metadata' && !hasPredatoryOrUnverifiableCue) {
      reliabilityTier = 'priority_1_primary';
      reliabilityScore = 89;
    } else {
      reliabilityTier = 'priority_2_research';
      reliabilityScore = verificationStatus === 'verification_failed' ? 42 : 76;
    }
  } else if (
    matchesDomainList(lowerDomain, ESTABLISHED_JOURNALISM_DOMAINS) ||
    input.channel === 'Google News RSS' ||
    input.categoryHint === 'Reputable Journalism'
  ) {
    // Established outlets score slightly higher than generic unvetted RSS domains
    const knownOutlet = matchesDomainList(lowerDomain, ESTABLISHED_JOURNALISM_DOMAINS);
    reliabilityTier = 'priority_3_journalism';
    reliabilityScore = knownOutlet ? 68 : 54;
    if (!knownOutlet) {
      warnings.push(
        'Secondary news report from an outlet outside the pre-vetted institutional journalism registry.'
      );
    }
  } else {
    reliabilityTier = 'priority_4_other';
    reliabilityScore = input.channel === 'Wikipedia' ? 50 : 38;
  }

  if (verificationStatus === 'metadata_mismatch') {
    reliabilityScore = Math.min(reliabilityScore, 45);
  } else if (verificationStatus === 'verification_failed') {
    reliabilityScore = Math.min(reliabilityScore, 30);
  }
  if (hasPredatoryOrUnverifiableCue) {
    reliabilityScore = Math.max(15, reliabilityScore - 20);
  }
  if (input.isInternalCorpus) {
    reliabilityScore = Math.min(reliabilityScore, 65);
  }

  let evidenceNature: EvidenceNature = 'secondary_reporting';
  if (input.isInternalCorpus) {
    evidenceNature = 'indexed_archive';
  } else if (input.channel === 'World Bank' && /open data|indicator/i.test(input.originalTitle)) {
    evidenceNature = 'official_dataset';
  } else if (input.channel === 'Wikipedia') {
    evidenceNature = 'encyclopedic_reference';
  } else if (
    reliabilityTier === 'priority_1_primary' ||
    reliabilityTier === 'priority_2_research'
  ) {
    evidenceNature = 'primary_evidence';
  } else {
    evidenceNature = 'secondary_reporting';
  }

  const studyType = classifyStudyType(input);
  const contentAccessLevel = determineContentAccessLevel({
    url: input.url,
    extractedText: input.extractedText,
    hasAbstract: input.hasAbstract,
    isInternalCorpus: input.isInternalCorpus,
    corpusContentDepth: input.corpusContentDepth,
    verificationStatus,
  });

  if (contentAccessLevel === 'Snippet Only' || contentAccessLevel === 'Metadata Only') {
    warnings.push(
      `Only limited text was available (${contentAccessLevel}); full manuscript or full webpage was not reviewed.`
    );
  }

  return {
    reliabilityTier,
    reliabilityScore,
    isLowCredibilityHost: isUserGeneratedHost,
    hasPredatoryOrUnverifiableCue,
    evidenceNature,
    studyType,
    contentAccessLevel,
    verificationStatus,
    warnings,
  };
}

/**
 * Calibrates the 5-tier research EvidenceClassification based on qualitative verdict,
 * source authority tiers, verification status, access depth, and source independence.
 */
export function calibrateEvidenceClassification(
  assessment: AssessmentLabel,
  sources: VerifiedSource[],
  independentSourceCount: number
): EvidenceClassification {
  if (sources.length === 0) {
    return 'Insufficient Evidence';
  }

  if (assessment === 'Not Sufficiently Supported') {
    return 'Insufficient Evidence';
  }

  const isHighTierSource = (s: VerifiedSource): boolean => {
    if (s.reliabilityTier) {
      return s.reliabilityTier === 'priority_1_primary' || s.reliabilityTier === 'priority_2_research';
    }
    return (
      s.category === 'Academic & Scientific' ||
      s.category === 'Government & Official' ||
      s.category === 'International Organization'
    );
  };

  if (assessment === 'Mixed Evidence' || assessment === 'Contradicted by Available Evidence') {
    const hasHighQualityEvidence = sources.some(isHighTierSource);
    return hasHighQualityEvidence ? 'Conflicting Evidence' : 'Limited Evidence';
  }

  const primaryOrResearchCount = sources.filter(
    (s) =>
      isHighTierSource(s) &&
      s.verificationStatus !== 'verification_failed' &&
      s.verificationStatus !== 'metadata_mismatch' &&
      s.evidenceNature !== 'indexed_archive'
  ).length;

  const substantiveAccessCount = sources.filter(
    (s) =>
      s.contentAccessLevel === 'Full Text Reviewed' ||
      s.contentAccessLevel === 'Abstract Reviewed'
  ).length;

  if (
    assessment === 'Strongly Supported' &&
    primaryOrResearchCount >= 2 &&
    independentSourceCount >= 2 &&
    substantiveAccessCount >= 1
  ) {
    return 'Strong Evidence';
  }

  if (
    (assessment === 'Strongly Supported' || assessment === 'Partially Supported') &&
    primaryOrResearchCount >= 1 &&
    independentSourceCount >= 1
  ) {
    return 'Moderate Evidence';
  }

  return 'Limited Evidence';
}
