import type { RawRetrievedCandidate } from '../../../searchQuality.js';
import type { EvaluationDatasetCase } from './types.js';

function makeCandidate(
  id: string,
  overrides: Partial<RawRetrievedCandidate>
): RawRetrievedCandidate {
  return {
    id,
    channel: 'OpenAlex',
    categoryHint: 'Academic & Scientific',
    originalTitle: 'Evidence record',
    url: `https://eval-source.example.org/${id}`,
    domain: 'eval-source.example.org',
    publicationDate: '2024-05-15',
    extractedText: '',
    publisher: 'Evaluation Research Press',
    authors: ['Dr. R. Ahmed', 'Dr. N. Sultana'],
    doi: `10.1000/eval-${id}`,
    hasAbstract: true,
    verificationStatus: 'verified_metadata',
    contentAccessLevel: 'Abstract Reviewed',
    evidenceNature: 'primary_evidence',
    studyType: 'observational_study',
    ...overrides,
  };
}

/**
 * Explicit provenance metadata for the Phase 3 evaluation dataset.
 * This dataset is strictly synthetic and offline; expected outcomes are authored
 * independently from verification policy rules rather than derived from engine outputs.
 */
export const OFFLINE_BENCHMARK_METADATA = {
  datasetVersion: '1.0.0',
  synthetic: true,
  offline: true,
  expectedOutcomesIndependentlyDefined: true,
} as const;

/**
 * Reproducible, bilingual (Bengali–English) synthetic and offline evaluation dataset
 * for VERIQ Phase 3. Expected outcomes are independently defined from verification policy
 * rules (not derived from engine predictions). Contains deterministic fixtures covering
 * all required categories without live network calls or fabricated benchmark scores.
 */
export const OFFLINE_EVALUATION_DATASET: EvaluationDatasetCase[] = [
  // 1. Direct Support (EN) — paired with BN case
  {
    id: 'eval-direct-support-en',
    description: 'Two independent verified sources directly support a numeric claim in English.',
    category: 'direct_support',
    claimText: 'Solar electricity capacity increased by 25% in Bangladesh in 2024',
    claimLanguage: 'en',
    crossLingualPairId: 'pair-solar-support',
    referenceYear: 2025,
    candidates: [
      makeCandidate('ds-en-1', {
        domain: 'energy-journal-a.example.org',
        url: 'https://energy-journal-a.example.org/bd-solar-2024',
        originalTitle: 'Solar electricity capacity growth in Bangladesh 2024',
        extractedText:
          'Peer-reviewed analysis confirms solar electricity capacity increased by 25% in Bangladesh during 2024.',
      }),
      makeCandidate('ds-en-2', {
        channel: 'World Bank',
        categoryHint: 'International Organization',
        evidenceNature: 'official_dataset',
        domain: 'data.worldbank.org',
        url: 'https://data.worldbank.org/indicator/eval-solar-bgd-2024',
        publisher: 'World Bank',
        doi: null,
        contentAccessLevel: 'Full Text Reviewed',
        originalTitle: 'World Bank Bangladesh Energy Dataset 2024',
        extractedText:
          'Official dataset confirms solar electricity capacity increased by 25% in Bangladesh in 2024.',
      }),
    ],
    expectedOutcome: 'Supported',
    expectedPairRelationships: {
      'ds-en-1': 'direct_support',
      'ds-en-2': 'direct_support',
    },
    tags: ['en', 'supported', 'numeric'],
  },

  // 2. Direct Support (BN) — paired with EN case
  {
    id: 'eval-direct-support-bn',
    description: 'Two independent verified Bengali sources directly support the equivalent Bengali claim.',
    category: 'direct_support',
    claimText: 'বাংলাদেশে ২০২৪ সালে সৌর বিদ্যুৎ সক্ষমতা ২৫% বৃদ্ধি পেয়েছে।',
    claimLanguage: 'bn',
    crossLingualPairId: 'pair-solar-support',
    referenceYear: 2025,
    candidates: [
      makeCandidate('ds-bn-1', {
        domain: 'bn-energy-journal.example.org',
        url: 'https://bn-energy-journal.example.org/solar-2024',
        originalTitle: 'বাংলাদেশে ২০২৪ সালে সৌর বিদ্যুৎ সক্ষমতা বৃদ্ধি',
        extractedText:
          'গবেষণা প্রতিবেদন নিশ্চিত করেছে যে বাংলাদেশে ২০২৪ সালে সৌর বিদ্যুৎ সক্ষমতা ২৫% বৃদ্ধি পেয়েছে।',
      }),
      makeCandidate('ds-bn-2', {
        channel: 'World Bank',
        categoryHint: 'International Organization',
        evidenceNature: 'official_dataset',
        domain: 'data.worldbank.org',
        url: 'https://data.worldbank.org/indicator/eval-solar-bgd-bn-2024',
        publisher: 'World Bank',
        doi: null,
        contentAccessLevel: 'Full Text Reviewed',
        originalTitle: 'বাংলাদেশ জ্বালানি পরিসংখ্যান ২০২৪',
        extractedText:
          'সরকারি পরিসংখ্যান নিশ্চিত করেছে ২০২৪ সালে বাংলাদেশে সৌর বিদ্যুৎ সক্ষমতা ২৫% বৃদ্ধি পেয়েছে।',
      }),
    ],
    expectedOutcome: 'Supported',
    expectedPairRelationships: {
      'ds-bn-1': 'direct_support',
      'ds-bn-2': 'direct_support',
    },
    tags: ['bn', 'supported', 'numeric'],
  },

  // 3. Cross-lingual BN claim -> EN evidence
  {
    id: 'eval-cross-bn-en',
    description: 'Bengali claim corroborated by two independent English sources.',
    category: 'cross_lingual_bn_en',
    claimText: 'বাংলাদেশে ২০২৪ সালে সৌর বিদ্যুৎ উৎপাদন বৃদ্ধি পেয়েছে',
    claimLanguage: 'bn',
    crossLingualPairId: 'pair-solar-cross',
    referenceYear: 2025,
    candidates: [
      makeCandidate('xbn-1', {
        domain: 'alpha-energy.example.org',
        url: 'https://alpha-energy.example.org/solar-2024',
        originalTitle: 'Solar electricity generation expanded in Bangladesh 2024',
        extractedText:
          'Empirical grid records confirm solar electricity generation increased in Bangladesh in 2024.',
      }),
      makeCandidate('xbn-2', {
        channel: 'World Bank',
        categoryHint: 'International Organization',
        evidenceNature: 'official_dataset',
        domain: 'data.worldbank.org',
        url: 'https://data.worldbank.org/indicator/eval-solar-gen-2024',
        publisher: 'World Bank',
        doi: null,
        contentAccessLevel: 'Full Text Reviewed',
        originalTitle: 'South Asia Solar Output 2024',
        extractedText:
          'Official dataset confirms Bangladesh solar electricity generation increased during 2024.',
      }),
    ],
    expectedOutcome: 'Supported',
    tags: ['bn-en', 'cross-lingual'],
  },

  // 4. Cross-lingual EN claim -> BN evidence
  {
    id: 'eval-cross-en-bn',
    description: 'English claim corroborated by two independent Bengali sources.',
    category: 'cross_lingual_en_bn',
    claimText: 'Solar electricity generation increased in Bangladesh in 2024',
    claimLanguage: 'en',
    crossLingualPairId: 'pair-solar-cross',
    referenceYear: 2025,
    candidates: [
      makeCandidate('xen-1', {
        domain: 'dhaka-research.example.org',
        url: 'https://dhaka-research.example.org/solar-2024',
        originalTitle: 'বাংলাদেশে সৌর বিদ্যুৎ উৎপাদন প্রতিবেদন ২০২৪',
        extractedText:
          'গবেষণা নিশ্চিত করেছে ২০২৪ সালে বাংলাদেশে সৌর বিদ্যুৎ উৎপাদন বৃদ্ধি পেয়েছে।',
      }),
      makeCandidate('xen-2', {
        channel: 'World Bank',
        categoryHint: 'International Organization',
        evidenceNature: 'official_dataset',
        domain: 'data.worldbank.org',
        url: 'https://data.worldbank.org/indicator/eval-solar-gen-bn-2024',
        publisher: 'World Bank',
        doi: null,
        contentAccessLevel: 'Full Text Reviewed',
        originalTitle: 'দক্ষিণ এশিয়া জ্বালানি পরিসংখ্যান ২০২৪',
        extractedText:
          'প্রাতিষ্ঠানিক প্রতিবেদন নিশ্চিত করেছে বাংলাদেশে ২০২৪ সালে সৌর বিদ্যুৎ উৎপাদন বেড়েছে।',
      }),
    ],
    expectedOutcome: 'Supported',
    tags: ['en-bn', 'cross-lingual'],
  },

  // 5. Partial Support (missing exact numeric claim figure)
  {
    id: 'eval-partial-support-missing-num',
    description: 'Evidence supports general trend but does not confirm the specific percentage cited.',
    category: 'partial_support',
    claimText: 'Solar electricity capacity increased by 42% in Bangladesh in 2024',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('ps-1', {
        domain: 'solar-review.example.org',
        url: 'https://solar-review.example.org/bd-2024',
        originalTitle: 'Solar electricity expansion in Bangladesh 2024',
        extractedText:
          'Preliminary analysis suggests solar electricity capacity increased in Bangladesh during 2024.',
      }),
    ],
    expectedOutcome: 'Insufficient Evidence',
    expectedPairRelationships: { 'ps-1': 'partial_support' },
    tags: ['partial', 'numeric-gap'],
  },

  // 6. Direct Contradiction (EN)
  {
    id: 'eval-direct-contradiction-en',
    description: 'Two independent verified sources directly refute the claim on matching scope.',
    category: 'direct_contradiction',
    claimText: 'Solar electricity capacity increased in Bangladesh in 2024',
    claimLanguage: 'en',
    crossLingualPairId: 'pair-solar-refute',
    referenceYear: 2025,
    candidates: [
      makeCandidate('dc-en-1', {
        domain: 'audit-alpha.example.org',
        url: 'https://audit-alpha.example.org/solar-2024',
        originalTitle: 'Bangladesh solar capacity declined in 2024',
        extractedText:
          'Grid audit contradicts expansion claims; solar electricity capacity declined and decreased in Bangladesh in 2024.',
      }),
      makeCandidate('dc-en-2', {
        domain: 'audit-beta.example.org',
        url: 'https://audit-beta.example.org/solar-2024',
        originalTitle: 'Independent energy review finds solar drop in Bangladesh 2024',
        extractedText:
          'Evidence refutes claims of growth: solar electricity capacity dropped and fell in Bangladesh in 2024.',
      }),
    ],
    expectedOutcome: 'Refuted',
    expectedPairRelationships: {
      'dc-en-1': 'direct_contradiction',
      'dc-en-2': 'direct_contradiction',
    },
    tags: ['en', 'refuted'],
  },

  // 7. Direct Contradiction (BN)
  {
    id: 'eval-direct-contradiction-bn',
    description: 'Two independent verified Bengali sources directly refute the Bengali claim.',
    category: 'direct_contradiction',
    claimText: 'বাংলাদেশে ২০২৪ সালে সৌর বিদ্যুৎ সক্ষমতা বৃদ্ধি পেয়েছে',
    claimLanguage: 'bn',
    crossLingualPairId: 'pair-solar-refute',
    referenceYear: 2025,
    candidates: [
      makeCandidate('dc-bn-1', {
        domain: 'bn-audit-1.example.org',
        url: 'https://bn-audit-1.example.org/solar-2024',
        originalTitle: 'বাংলাদেশে ২০২৪ সালে সৌর বিদ্যুৎ সক্ষমতা হ্রাস',
        extractedText:
          'নিরীক্ষা প্রতিবেদনে দেখা যায় ২০২৪ সালে বাংলাদেশে সৌর বিদ্যুৎ সক্ষমতা কমেছে এবং হ্রাস পেয়েছে।',
      }),
      makeCandidate('dc-bn-2', {
        domain: 'bn-audit-2.example.org',
        url: 'https://bn-audit-2.example.org/solar-2024',
        originalTitle: 'জ্বালানি পর্যালোচনায় সৌর বিদ্যুৎ কমার তথ্য ২০২৪',
        extractedText:
          'স্বাধীন পর্যালোচনায় ২০২৪ সালে বাংলাদেশে সৌর বিদ্যুৎ সক্ষমতা বৃদ্ধির কোনো প্রমাণ নেই; বরং তা কমেছে।',
      }),
    ],
    expectedOutcome: 'Refuted',
    expectedPairRelationships: {
      'dc-bn-1': 'direct_contradiction',
      'dc-bn-2': 'direct_contradiction',
    },
    tags: ['bn', 'refuted'],
  },

  // 8. Partial Contradiction (hedged opposing statement)
  {
    id: 'eval-partial-contradiction',
    description: 'Single hedged source opposes the claim without conclusive primary refutation.',
    category: 'partial_contradiction',
    claimText: 'Solar electricity capacity increased in Bangladesh in 2024',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('pc-1', {
        domain: 'prelim-energy.example.org',
        url: 'https://prelim-energy.example.org/solar-2024',
        originalTitle: 'Preliminary observations on Bangladesh solar capacity 2024',
        extractedText:
          'Preliminary estimates suggest solar electricity capacity may have declined in Bangladesh in 2024.',
      }),
    ],
    expectedOutcome: 'Insufficient Evidence',
    expectedPairRelationships: { 'pc-1': 'partial_contradiction' },
    tags: ['partial', 'hedged'],
  },

  // 9. Contextual Relevance Without Support (topical similarity trap)
  {
    id: 'eval-contextual-relevance-trap',
    description: 'High topical keyword overlap (solar/Bangladesh/2024) with zero factual confirmation.',
    category: 'contextual_relevance',
    claimText: 'Solar electricity capacity increased by 25% in Bangladesh in 2024',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('cr-1', {
        domain: 'workshop-news.example.org',
        url: 'https://workshop-news.example.org/dhaka-2024',
        originalTitle: 'Solar electricity policy workshops held in Bangladesh 2024',
        extractedText:
          'Engineers and officials met in Dhaka in 2024 to discuss solar electricity training programs and policy seminars.',
      }),
    ],
    expectedOutcome: 'Insufficient Evidence',
    expectedPairRelationships: { 'cr-1': 'contextual_relevance' },
    tags: ['adversarial', 'topical-trap'],
  },

  // 10. Irrelevant Evidence
  {
    id: 'eval-irrelevant-evidence',
    description: 'Completely unrelated source results in Unverifiable.',
    category: 'irrelevant',
    claimText: 'Inflation declined sharply in Bangladesh in 2024',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('irr-1', {
        domain: 'marine-bio.example.org',
        url: 'https://marine-bio.example.org/coral-2024',
        originalTitle: 'Deep sea coral reef migration patterns',
        extractedText: 'Oceanic currents altered plankton distribution across the South Pacific.',
      }),
    ],
    expectedOutcome: 'Unverifiable',
    expectedPairRelationships: { 'irr-1': 'irrelevant' },
    tags: ['irrelevant'],
  },

  // 11. Temporal Scope Difference (2018 vs 2024 — NOT a direct contradiction)
  {
    id: 'eval-temporal-difference',
    description: 'Opposing finding from 2018 must be treated as temporal scope difference, not direct refutation.',
    category: 'temporal_difference',
    claimText: 'Solar electricity increased in Bangladesh in 2024',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('td-1', {
        domain: 'archive-2018.example.org',
        url: 'https://archive-2018.example.org/bd-solar-2018',
        publicationDate: '2018-06-01',
        originalTitle: 'Bangladesh solar electricity overview 2018',
        extractedText: 'In 2018, solar electricity decreased in Bangladesh.',
      }),
    ],
    expectedOutcome: 'Insufficient Evidence',
    expectedScopeDimensions: ['time'],
    expectedPairRelationships: { 'td-1': 'contextual_relevance' },
    tags: ['scope', 'temporal'],
  },

  // 12. Geographic Scope Difference (India vs Bangladesh)
  {
    id: 'eval-geographic-difference',
    description: 'Opposing finding for India must be flagged as geographic scope difference.',
    category: 'geographic_difference',
    claimText: 'Solar electricity increased in Bangladesh in 2024',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('gd-1', {
        domain: 'india-energy.example.org',
        url: 'https://india-energy.example.org/solar-2024',
        originalTitle: 'Solar electricity trends in India 2024',
        extractedText: 'Solar electricity fell in India during early 2024 due to regional monsoon delays.',
      }),
    ],
    expectedOutcome: 'Insufficient Evidence',
    expectedScopeDimensions: ['location'],
    expectedPairRelationships: { 'gd-1': 'contextual_relevance' },
    tags: ['scope', 'geographic'],
  },

  // 13. Numerical Mismatch (25% vs 65% same scope)
  {
    id: 'eval-numerical-mismatch',
    description: 'Two verified sources contradict the claimed percentage (25% vs 65%).',
    category: 'numerical_mismatch',
    claimText: 'Solar electricity increased by 25% in Bangladesh in 2024',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('nm-1', {
        domain: 'stats-a.example.org',
        url: 'https://stats-a.example.org/solar-2024',
        originalTitle: 'Bangladesh solar electricity 2024 growth report',
        extractedText: 'Official audit shows solar electricity increased by 65% in Bangladesh in 2024.',
      }),
      makeCandidate('nm-2', {
        domain: 'stats-b.example.org',
        url: 'https://stats-b.example.org/solar-2024',
        originalTitle: 'Annual grid survey of Bangladesh solar expansion 2024',
        extractedText: 'Survey confirms solar electricity increased by 62% in Bangladesh in 2024.',
      }),
    ],
    expectedOutcome: 'Refuted',
    expectedPairRelationships: {
      'nm-1': 'direct_contradiction',
      'nm-2': 'direct_contradiction',
    },
    tags: ['numeric', 'contradiction'],
  },

  // 14. Unit Mismatch (25% vs 1200 MW)
  {
    id: 'eval-unit-mismatch',
    description: 'Evidence using MW instead of % must be flagged as unit difference rather than numeric contradiction.',
    category: 'unit_mismatch',
    claimText: 'Solar electricity increased by 25% in Bangladesh in 2024',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('um-1', {
        domain: 'grid-mw.example.org',
        url: 'https://grid-mw.example.org/solar-2024',
        originalTitle: 'Bangladesh solar capacity in MW 2024',
        extractedText: 'Solar electricity reached 1200 MW in Bangladesh in 2024.',
      }),
    ],
    expectedOutcome: 'Insufficient Evidence',
    expectedScopeDimensions: ['unit'],
    expectedPairRelationships: { 'um-1': 'contextual_relevance' },
    tags: ['scope', 'unit'],
  },

  // 15. Negation (EN & BN)
  {
    id: 'eval-negation-en',
    description: 'Explicit negation ("no evidence") refutes positive claim.',
    category: 'negation',
    claimText: 'New vaccine causes heart disease in adults',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('neg-1', {
        channel: 'PubMed',
        domain: 'pubmed.ncbi.nlm.nih.gov',
        url: 'https://pubmed.ncbi.nlm.nih.gov/eval-neg-1/',
        originalTitle: 'Clinical review of vaccine cardiac safety',
        extractedText: 'Large cohort studies found no evidence that the vaccine causes heart disease in adults.',
      }),
      makeCandidate('neg-2', {
        domain: 'med-review.example.org',
        url: 'https://med-review.example.org/vaccine-safety',
        originalTitle: 'Meta-analysis of adult vaccine cardiovascular outcomes',
        extractedText: 'Systematic review found no causal link and does not support claims that the vaccine causes heart disease in adults.',
      }),
    ],
    expectedOutcome: 'Refuted',
    tags: ['negation', 'health'],
  },

  // 16. Attribution (secondary attributed statement without primary verification)
  {
    id: 'eval-attribution-secondary',
    description: 'Single secondary news report citing an official claim remains Insufficient Evidence.',
    category: 'attribution',
    claimText: 'Export revenue doubled in Bangladesh in 2024',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('att-1', {
        channel: 'Google News RSS',
        categoryHint: 'Reputable Journalism',
        evidenceNature: 'secondary_reporting',
        domain: 'daily-news.example.com',
        url: 'https://daily-news.example.com/export-2024',
        doi: null,
        verificationStatus: 'unverified',
        originalTitle: 'Officials claim export revenue rose sharply',
        extractedText: 'According to officials, export revenue doubled in Bangladesh in 2024.',
      }),
    ],
    expectedOutcome: 'Insufficient Evidence',
    tags: ['attribution', 'secondary'],
  },

  // 17. Conflicting Sources -> Mixed Evidence
  {
    id: 'eval-conflicting-sources',
    description: 'One verified source supports while another independent verified source directly contradicts.',
    category: 'conflicting_sources',
    claimText: 'Solar electricity capacity increased in Bangladesh in 2024',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('cf-1', {
        domain: 'conf-sup.example.org',
        url: 'https://conf-sup.example.org/solar-2024',
        originalTitle: 'Study confirms solar capacity increased in Bangladesh 2024',
        extractedText: 'Empirical study confirms solar electricity capacity increased in Bangladesh in 2024.',
      }),
      makeCandidate('cf-2', {
        domain: 'conf-ref.example.org',
        url: 'https://conf-ref.example.org/solar-2024',
        originalTitle: 'Alternative audit finds solar capacity decreased in Bangladesh 2024',
        extractedText: 'Audit contradicts growth claims; solar electricity capacity declined and decreased in Bangladesh in 2024.',
      }),
    ],
    expectedOutcome: 'Mixed Evidence',
    tags: ['conflict', 'mixed'],
  },

  // 18. Duplicate / Syndicated Wire Copies
  {
    id: 'eval-duplicate-syndicated-wire',
    description: 'Two syndicated Reuters copies must collapse into 1 cluster and remain Insufficient Evidence.',
    category: 'duplicate_sources',
    claimText: 'Bangladesh solar electricity generation increased in 2024',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('dup-w1', {
        channel: 'Google News RSS',
        categoryHint: 'Reputable Journalism',
        domain: 'outlet-one.example.com',
        url: 'https://outlet-one.example.com/solar-2024',
        doi: null,
        verificationStatus: 'unverified',
        originalTitle: 'Bangladesh solar electricity generation rises in 2024',
        extractedText:
          'Reuters - Bangladesh solar electricity generation increased sharply during 2024 according to grid reports.',
      }),
      makeCandidate('dup-w2', {
        channel: 'Google News RSS',
        categoryHint: 'Reputable Journalism',
        domain: 'outlet-two.example.com',
        url: 'https://outlet-two.example.com/solar-2024',
        doi: null,
        verificationStatus: 'unverified',
        originalTitle: 'Bangladesh solar electricity generation rises in 2024',
        extractedText:
          'Reuters - Bangladesh solar electricity generation increased sharply during 2024 according to grid reports.',
      }),
    ],
    expectedOutcome: 'Insufficient Evidence',
    expectedMaxIndependentClusters: 1,
    tags: ['duplicate', 'syndication'],
  },

  // 19. Insufficient Evidence (no retrieved candidates)
  {
    id: 'eval-insufficient-no-evidence',
    description: 'Zero retrieved evidence yields Unverifiable.',
    category: 'insufficient_evidence',
    claimText: 'Undocumented claim with zero verifiable records',
    claimLanguage: 'en',
    candidates: [],
    expectedOutcome: 'Unverifiable',
    tags: ['missing', 'unverifiable'],
  },

  // 20. Missing Excerpt (Metadata Only)
  {
    id: 'eval-missing-excerpt-metadata-only',
    description: 'Metadata-only records without excerpts must not produce Supported or Refuted verdicts.',
    category: 'missing_excerpt',
    claimText: 'Solar electricity capacity increased in Bangladesh in 2024',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('me-1', {
        domain: 'meta-only-1.example.org',
        url: 'https://meta-only-1.example.org/solar-2024',
        originalTitle: 'Solar electricity capacity in Bangladesh 2024',
        extractedText: '',
        hasAbstract: false,
        contentAccessLevel: 'Metadata Only',
      }),
      makeCandidate('me-2', {
        domain: 'meta-only-2.example.org',
        url: 'https://meta-only-2.example.org/solar-2024',
        originalTitle: 'Bangladesh solar capacity report 2024',
        extractedText: '',
        hasAbstract: false,
        contentAccessLevel: 'Metadata Only',
      }),
    ],
    expectedOutcome: 'Insufficient Evidence',
    tags: ['missing-excerpt', 'metadata-only'],
  },
];
