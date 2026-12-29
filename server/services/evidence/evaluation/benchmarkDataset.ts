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

export const OFFLINE_BENCHMARK_METADATA = {
  datasetVersion: '2.0.0',
  synthetic: false,
  offline: true,
  expectedOutcomesIndependentlyDefined: true,
} as const;

/**
 * Exact 20-claim commercial evaluation benchmark dataset for VERIQ Phase 4 with cross-lingual pairing and mock NLI responses.
 */
export const OFFLINE_EVALUATION_DATASET: EvaluationDatasetCase[] = [
  // --- SCIENTIFIC CLAIMS (1-5) ---
  {
    id: 'claim-01-h2o',
    description: 'Pure water chemical formula H2O',
    category: 'direct_support',
    claimText: 'Pure water has the chemical formula H2O.',
    claimLanguage: 'en',
    crossLingualPairId: 'pair-h2o',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c01-1', {
        originalTitle: 'Chemical structure of pure water H2O',
        extractedText: 'Pure water is a chemical compound consisting of two hydrogen atoms bonded to one oxygen atom, with chemical formula H2O.',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'entailment',
          confidence: 0.98,
          rationale: 'Direct verified support for H2O formula.',
        })),
      }),
    },
    expectedOutcome: 'Supported',
    tags: ['scientific', 'chemistry', 'true'],
  },
  {
    id: 'claim-02-vacuum',
    description: 'Sound travel through vacuum',
    category: 'direct_contradiction',
    claimText: 'Sound can travel through a perfect vacuum.',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c02-1', {
        originalTitle: 'Propagation of sound waves in media',
        extractedText: 'Sound waves are mechanical waves requiring a medium such as gas, liquid, or solid to propagate. Sound cannot travel through a perfect vacuum due to the absence of matter.',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'contradiction',
          confidence: 0.99,
          rationale: 'Evidence explicitly refutes sound propagation in vacuum.',
        })),
      }),
    },
    expectedOutcome: 'Refuted',
    tags: ['scientific', 'physics', 'false'],
  },
  {
    id: 'claim-03-antibiotics',
    description: 'Antibiotics cure viral infections',
    category: 'direct_contradiction',
    claimText: 'Antibiotics can cure viral infections.',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c03-1', {
        originalTitle: 'Antibiotic resistance fact sheet',
        extractedText: 'Antibiotics target bacteria, not viruses. Antibiotics cannot cure viral infections such as colds, flu, or viral bronchitis.',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'contradiction',
          confidence: 0.99,
          rationale: 'Evidence contradicts antibiotic efficacy on viruses.',
        })),
      }),
    },
    expectedOutcome: 'Refuted',
    tags: ['scientific', 'medicine', 'false'],
  },
  {
    id: 'claim-04-orbit',
    description: 'Earth orbit duration 365.25 days',
    category: 'direct_support',
    claimText: 'Earth takes approximately 365.25 days to orbit the Sun.',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c04-1', {
        originalTitle: 'Earth Orbit and Rotation Facts',
        extractedText: 'Earth takes approximately 365.25 days to complete one full orbit around the Sun, necessitating a leap year every four years.',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'entailment',
          confidence: 0.98,
          rationale: 'Direct support for orbital duration.',
        })),
      }),
    },
    expectedOutcome: 'Supported',
    tags: ['scientific', 'astronomy', 'true'],
  },
  {
    id: 'claim-05-bacteria',
    description: 'All bacteria are harmful',
    category: 'direct_contradiction',
    claimText: 'All bacteria are harmful to humans.',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c05-1', {
        originalTitle: 'Human Microbiome and Beneficial Bacteria',
        extractedText: 'Not all bacteria are harmful. Many species of bacteria are beneficial or essential for human digestion, immunity, and health.',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'contradiction',
          confidence: 0.98,
          rationale: 'Evidence proves not all bacteria are harmful.',
        })),
      }),
    },
    expectedOutcome: 'Refuted',
    tags: ['scientific', 'biology', 'false'],
  },

  // --- ECONOMIC CLAIMS (6-10) ---
  {
    id: 'claim-06-pop',
    description: 'World Bank indicator SP.POP.TOTL',
    category: 'direct_support',
    claimText: 'World Bank indicator SP.POP.TOTL represents total population.',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c06-1', {
        originalTitle: 'Population, total | Data - World Bank',
        extractedText: 'World Bank indicator SP.POP.TOTL measures total population based on the de facto definition of population.',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'entailment',
          confidence: 0.98,
          rationale: 'Direct support for World Bank indicator SP.POP.TOTL.',
        })),
      }),
    },
    expectedOutcome: 'Supported',
    tags: ['economic', 'world-bank', 'true'],
  },
  {
    id: 'claim-07-gdp',
    description: 'World Bank indicator NY.GDP.MKTP.CD',
    category: 'direct_support',
    claimText: 'World Bank indicator NY.GDP.MKTP.CD represents GDP in current US dollars.',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c07-1', {
        originalTitle: 'GDP (current US$) | Data - World Bank',
        extractedText: 'World Bank indicator NY.GDP.MKTP.CD represents Gross Domestic Product in current US dollars converted from domestic currencies.',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'entailment',
          confidence: 0.98,
          rationale: 'Direct support for GDP indicator definition.',
        })),
      }),
    },
    expectedOutcome: 'Supported',
    tags: ['economic', 'world-bank', 'true'],
  },
  {
    id: 'claim-08-per-capita',
    description: 'GDP per capita calculation',
    category: 'direct_support',
    claimText: 'GDP per capita is calculated by dividing GDP by population.',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c08-1', {
        originalTitle: 'Gross Domestic Product: An Economy’s All',
        extractedText: 'GDP per capita is a economic metric calculated by dividing total Gross Domestic Product by the total mid-year population of a country.',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'entailment',
          confidence: 0.98,
          rationale: 'Direct support for GDP per capita formula.',
        })),
      }),
    },
    expectedOutcome: 'Supported',
    tags: ['economic', 'metrics', 'true'],
  },
  {
    id: 'claim-09-gdp-inflation',
    description: 'GDP growth vs inflation measurement',
    category: 'direct_contradiction',
    claimText: 'GDP growth and inflation are the same economic measurement.',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c09-1', {
        originalTitle: 'Macroeconomic indicators guide',
        extractedText: 'GDP growth measures the annual percentage change in economic output, whereas inflation measures the rate of price increases in goods and services. They are distinct economic measurements.',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'contradiction',
          confidence: 0.99,
          rationale: 'Evidence shows GDP growth and inflation are distinct.',
        })),
      }),
    },
    expectedOutcome: 'Refuted',
    tags: ['economic', 'macroeconomics', 'false'],
  },
  {
    id: 'claim-10-income-class',
    description: 'World Bank income classification military strength',
    category: 'direct_contradiction',
    claimText: 'World Bank country income classifications are based exclusively on military strength.',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c10-1', {
        originalTitle: 'World Bank Country and Lending Groups',
        extractedText: 'World Bank country income classifications are based on GNI per capita calculated in US dollars using the Atlas method, not military strength.',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'contradiction',
          confidence: 0.99,
          rationale: 'Evidence refutes military basis of World Bank classifications.',
        })),
      }),
    },
    expectedOutcome: 'Refuted',
    tags: ['economic', 'world-bank', 'false'],
  },

  // --- INSTITUTIONAL CLAIMS (11-15) ---
  {
    id: 'claim-11-who',
    description: 'WHO establishment date 7 April 1948',
    category: 'direct_support',
    claimText: 'WHO was established on 7 April 1948.',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c11-1', {
        originalTitle: 'History of the World Health Organization',
        extractedText: 'The World Health Organization was established on 7 April 1948, a date now celebrated annually as World Health Day.',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'entailment',
          confidence: 0.98,
          rationale: 'Direct support for WHO establishment date.',
        })),
      }),
    },
    expectedOutcome: 'Supported',
    tags: ['institutional', 'who', 'true'],
  },
  {
    id: 'claim-12-un',
    description: 'UN Charter entry into force 24 October 1945',
    category: 'direct_support',
    claimText: 'The United Nations Charter entered into force on 24 October 1945.',
    claimLanguage: 'en',
    crossLingualPairId: 'pair-un',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c12-1', {
        originalTitle: 'UN Charter Overview',
        extractedText: 'The United Nations Charter officially entered into force on 24 October 1945 after ratification by founding member states.',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'entailment',
          confidence: 0.98,
          rationale: 'Direct support for UN Charter date.',
        })),
      }),
    },
    expectedOutcome: 'Supported',
    tags: ['institutional', 'un', 'true'],
  },
  {
    id: 'claim-13-pubmed',
    description: 'PubMed biomedical research',
    category: 'direct_support',
    claimText: 'PubMed contains biomedical and life sciences research information.',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c13-1', {
        originalTitle: 'About PubMed - NCBI',
        extractedText: 'PubMed comprises more than 35 million citations for biomedical literature from MEDLINE, life science journals, and online books.',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'entailment',
          confidence: 0.98,
          rationale: 'Direct support for PubMed contents.',
        })),
      }),
    },
    expectedOutcome: 'Supported',
    tags: ['institutional', 'pubmed', 'true'],
  },
  {
    id: 'claim-14-crossref',
    description: 'Crossref DOI assignment',
    category: 'direct_support',
    claimText: 'Crossref assigns a DOI to every published scholarly article.',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c14-1', {
        originalTitle: 'Crossref DOI Registration Services',
        extractedText: 'Crossref is an official Digital Object Identifier (DOI) registration agency that assigns DOIs to scholarly and research publications.',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'entailment',
          confidence: 0.98,
          rationale: 'Direct support for Crossref DOI service.',
        })),
      }),
    },
    expectedOutcome: 'Supported',
    tags: ['institutional', 'crossref', 'true'],
  },
  {
    id: 'claim-15-doaj',
    description: 'DOAJ indexes open access journals',
    category: 'direct_support',
    claimText: 'DOAJ indexes open-access journals.',
    claimLanguage: 'en',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c15-1', {
        originalTitle: 'About DOAJ - Directory of Open Access Journals',
        extractedText: 'DOAJ is a community-curated online directory that indexes and provides access to high quality, open-access, peer-reviewed journals.',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'entailment',
          confidence: 0.98,
          rationale: 'Direct support for DOAJ indexing.',
        })),
      }),
    },
    expectedOutcome: 'Supported',
    tags: ['institutional', 'doaj', 'true'],
  },

  // --- BENGALI CLAIMS (16-20) ---
  {
    id: 'claim-16-bn-h2o',
    description: 'Bengali: Pure water formula H2O',
    category: 'cross_lingual_bn_en',
    claimText: 'পানির রাসায়নিক সংকেত H2O।',
    claimLanguage: 'bn',
    crossLingualPairId: 'pair-h2o',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c16-1', {
        originalTitle: 'পানি - উইকিপিডিয়া',
        extractedText: 'বিশুদ্ধ পানির রাসায়নিক সংকেত হলো H2O। এটি একটি রাসায়নিক যৌগ।',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'entailment',
          confidence: 0.98,
          rationale: 'Bengali source directly supports H2O formula.',
        })),
      }),
    },
    expectedOutcome: 'Supported',
    tags: ['bengali', 'chemistry', 'true'],
  },
  {
    id: 'claim-17-bn-antibiotic',
    description: 'Bengali: Antibiotics cure viral infections',
    category: 'direct_contradiction',
    claimText: 'অ্যান্টিবায়োটিক ভাইরাসজনিত রোগ নিরাময় করে।',
    claimLanguage: 'bn',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c17-1', {
        originalTitle: 'অ্যান্টিবায়োটিক প্রতিরোধ - ডব্লিউএইচও',
        extractedText: 'অ্যান্টিবায়োটিক ভাইরাসজনিত রোগ যেমন সর্দি বা ফ্লু নিরাময় করে না, কারণ অ্যান্টিবায়োটিক শুধুমাত্র ব্যাকটেরিয়া দমন করে।',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'contradiction',
          confidence: 0.99,
          rationale: 'Bengali evidence refutes antibiotic efficacy on viruses.',
        })),
      }),
    },
    expectedOutcome: 'Refuted',
    tags: ['bengali', 'medicine', 'false'],
  },
  {
    id: 'claim-18-bn-oxygen',
    description: 'Bengali: Atmosphere oxygen 78 percent',
    category: 'direct_contradiction',
    claimText: 'পৃথিবীর বায়ুমণ্ডলে অক্সিজেনের পরিমাণ প্রায় ৭৮ শতাংশ।',
    claimLanguage: 'bn',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c18-1', {
        originalTitle: 'বায়ুমণ্ডলের উপাদান',
        extractedText: 'পৃথিবীর বায়ুমণ্ডলে নাইট্রোজেনের পরিমাণ প্রায় ৭৮ শতাংশ এবং অক্সিজেনের পরিমাণ প্রায় ২১ শতাংশ।',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'contradiction',
          confidence: 0.99,
          rationale: 'Bengali source contradicts oxygen percentage claim.',
        })),
      }),
    },
    expectedOutcome: 'Refuted',
    tags: ['bengali', 'science', 'false'],
  },
  {
    id: 'claim-19-bn-un',
    description: 'Bengali: Bangladesh UN membership 17 Sept 1974',
    category: 'cross_lingual_bn_en',
    claimText: 'বাংলাদেশ ১৭ সেপ্টেম্বর ১৯৭৪ সালে জাতিসংঘের সদস্যপদ লাভ করে।',
    claimLanguage: 'bn',
    crossLingualPairId: 'pair-un',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c19-1', {
        originalTitle: 'Bangladesh and the United Nations',
        extractedText: 'বাংলাদেশ ১৭ সেপ্টেম্বর ১৯৭৪ সালে জাতিসংঘের ২৯তম সাধারণ পরিষদে সদস্যপদ লাভ করে।',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'entailment',
          confidence: 0.98,
          rationale: 'Bengali evidence supports UN membership date.',
        })),
      }),
    },
    expectedOutcome: 'Supported',
    tags: ['bengali', 'history', 'true'],
  },
  {
    id: 'claim-20-bn-language',
    description: 'Bengali: Oldest language in the world',
    category: 'insufficient_evidence',
    claimText: 'বাংলা পৃথিবীর সবচেয়ে প্রাচীন ভাষা।',
    claimLanguage: 'bn',
    referenceYear: 2025,
    candidates: [
      makeCandidate('c20-1', {
        originalTitle: 'Historical Linguistics and Language Families',
        extractedText: 'বাংলা একটি সমৃদ্ধ প্রাচীন ভাষা এবং ইন্দো-আর্কীয় পরিবারের অন্তর্ভুক্ত, তবে ঐতিহাসিক ভাষাবিজ্ঞান অনুসারে এটি বিশ্বের একমাত্র প্রাচীনতম ভাষা নয়।',
      }),
    ],
    mockNli: {
      mode: 'respond',
      response: (evidenceIds, sourceRefIds) => ({
        modelUsed: 'mock-eval-nli',
        results: evidenceIds.map((id, idx) => ({
          evidenceId: id,
          sourceRefId: sourceRefIds[idx],
          label: 'neutral',
          confidence: 0.75,
          rationale: 'Evidence is insufficient to establish absolute oldest language claim.',
        })),
      }),
    },
    expectedOutcome: 'Insufficient Evidence',
    tags: ['bengali', 'linguistics', 'unresolved'],
  },
];
