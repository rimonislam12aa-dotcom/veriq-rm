import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildAdaptiveCounterQuery,
  buildQueryProfile,
  classifyQueryIntent,
  computeTitleSimilarity,
  deduplicateCandidates,
  extractCanonicalDoi,
  isValidPublicHttpUrl,
  sanitizeCounterQueryForIntent,
  scoreCandidateRelevance,
  selectRelevantSources,
  type RawRetrievedCandidate,
} from '../server/searchQuality.js';

test('SSRF protection rejects private, loopback, metadata, credentialed, and non-HTTP URLs', () => {
  const unsafe = [
    'http://localhost:3000/api',
    'http://127.0.0.1/secret',
    'http://169.254.169.254/latest/meta-data/',
    'http://10.0.0.5/internal',
    'http://192.168.1.1/router',
    'http://172.16.10.2/admin',
    'http://[::1]:8080/',
    'http://[::ffff:127.0.0.1]/',
    'https://user:pass@example.com/resource',
    'file:///etc/passwd',
    'javascript:alert(1)',
  ];
  for (const url of unsafe) {
    assert.equal(isValidPublicHttpUrl(url), false, `Expected unsafe URL rejected: ${url}`);
  }

  const safe = [
    'https://api.openalex.org/works/W12345',
    'https://doi.org/10.1016/j.rser.2023.113500',
    'https://en.wikipedia.org/wiki/Solar_power',
  ];
  for (const url of safe) {
    assert.equal(isValidPublicHttpUrl(url), true, `Expected public URL allowed: ${url}`);
  }
});

test('Query intent classification & adaptive counter-evidence avoid hardcoded environmental life cycle', () => {
  const sreIntent = classifyQueryIntent('Bangladesh government solar energy target 2030 SREDA');
  assert.equal(sreIntent.primaryIntent, 'policy_governance');
  assert.ok(sreIntent.secondaryIntents.includes('environment_energy'));
  assert.ok(sreIntent.regionHints.includes('BD'));

  const sreCounter = buildAdaptiveCounterQuery(
    'Bangladesh solar target SREDA',
    sreIntent.primaryIntent,
    sreIntent.secondaryIntents
  );
  assert.doesNotMatch(sreCounter, /environmental life cycle/i);
  assert.match(sreCounter, /(implementation|delay|challenges|grid)/i);

  const healthIntent = classifyQueryIntent('Do microplastics cause vascular inflammation in humans?');
  assert.equal(healthIntent.primaryIntent, 'health_biomed');
  const healthCounter = buildAdaptiveCounterQuery(
    'microplastics vascular inflammation',
    healthIntent.primaryIntent,
    healthIntent.secondaryIntents
  );
  assert.match(healthCounter, /(adverse|limitations|conflicting)/i);

  const econIntent = classifyQueryIntent('বাংলাদেশে মূল্যস্ফীতি ও কেন্দ্রীয় ব্যাংকের সুদের হার নীতি');
  assert.equal(econIntent.primaryIntent, 'economy_finance');
  assert.ok(econIntent.regionHints.includes('BD'));

  const sanitized = sanitizeCounterQueryForIntent(
    'Bangladesh policy limitations environmental life cycle',
    'Bangladesh inflation central bank policy',
    econIntent.primaryIntent,
    econIntent.secondaryIntents
  );
  assert.doesNotMatch(sanitized, /environmental life cycle/i);
  assert.match(sanitized, /(risks|fiscal|critique)/i);
});

test('DOI & fuzzy title deduplication merges OpenAlex + CrossRef + news headline variants and keeps richer source', () => {
  assert.equal(
    extractCanonicalDoi('http://dx.doi.org/10.1007/S11356-023-0001/'),
    '10.1007/s11356-023-0001'
  );

  const sim = computeTitleSimilarity(
    'Bangladesh aims for 40% renewable energy by 2041 - The Daily Star',
    'Bangladesh aims for 40% renewable energy by 2041 - TBS News'
  );
  assert.equal(sim.exactNormalized, true);

  const candidates: RawRetrievedCandidate[] = [
    {
      id: '',
      channel: 'CrossRef',
      doi: '10.1016/j.rser.2023.113500',
      hasAbstract: false,
      originalTitle: 'Solar energy roadmap and SREDA 2030 targets in Bangladesh.',
      url: 'http://dx.doi.org/10.1016/J.RSER.2023.113500',
      domain: 'dx.doi.org',
      categoryHint: 'Academic & Scientific',
      publicationDate: '2023-08',
      publisher: 'Elsevier',
      extractedText: 'Scholarly publication in Elsevier (2023-08).',
    },
    {
      id: '',
      channel: 'OpenAlex',
      doi: 'https://doi.org/10.1016/j.rser.2023.113500',
      hasAbstract: true,
      originalTitle: 'Solar energy roadmap and SREDA 2030 targets in Bangladesh',
      url: 'https://doi.org/10.1016/j.rser.2023.113500',
      domain: 'doi.org',
      categoryHint: 'Academic & Scientific',
      publicationDate: null,
      publisher: 'Renewable and Sustainable Energy Reviews',
      extractedText:
        'Peer-reviewed work. Abstract: This study evaluates Bangladesh SREDA 2030 solar photovoltaic targets, rooftop net metering, and grid bottlenecks.',
    },
    {
      id: '',
      channel: 'Google News RSS',
      hasAbstract: true,
      originalTitle: 'SREDA outlines 2030 rooftop solar target for Bangladesh - The Daily Star',
      url: 'https://news.google.com/rss/articles/CBMi111',
      domain: 'thedailystar.net',
      categoryHint: 'Reputable Journalism',
      publicationDate: '2025-02-10',
      publisher: 'The Daily Star',
      extractedText: 'Reported by The Daily Star on 2025-02-10. SREDA reviewed national solar deployment goals.',
    },
    {
      id: '',
      channel: 'Google News RSS',
      hasAbstract: true,
      originalTitle: 'SREDA outlines 2030 rooftop solar target for Bangladesh - Dhaka Tribune',
      url: 'https://news.google.com/rss/articles/CBMi222',
      domain: 'dhakatribune.com',
      categoryHint: 'Reputable Journalism',
      publicationDate: '2025-02-10',
      publisher: 'Dhaka Tribune',
      extractedText: 'Reported by Dhaka Tribune on 2025-02-10.',
    },
  ];

  const { unique, duplicatesRemovedCount } = deduplicateCandidates(candidates);
  assert.equal(duplicatesRemovedCount, 2);
  assert.equal(unique.length, 2);
  // Kept OpenAlex richer abstract AND preserved CrossRef's more specific publicationDate
  assert.equal(unique[0].channel, 'OpenAlex');
  assert.equal(unique[0].publicationDate, '2023-08');
  assert.ok(unique[0].extractedText.includes('Abstract:'));
});

test('Deterministic relevance scoring filters noisy CrossRef/Wikipedia/stale papers instead of padding to 16', () => {
  const profile = buildQueryProfile('Bangladesh government solar energy target 2030 SREDA', 'en');

  const noisyFrance: RawRetrievedCandidate = {
    id: '',
    channel: 'CrossRef',
    hasAbstract: false,
    originalTitle: 'Fiscal consolidation profile for France to achieve a 60% government debt to GDP target by 2030',
    url: 'https://doi.org/10.1787/888932836677',
    domain: 'doi.org',
    categoryHint: 'Academic & Scientific',
    publicationDate: null,
    extractedText: 'Scholarly publication in OECD Economic Surveys.',
  };

  const noisyBio: RawRetrievedCandidate = {
    id: '',
    channel: 'Wikipedia',
    hasAbstract: true,
    originalTitle: 'মোঃ মাহবুবুর রহমান (প্রকৌশলী) — Wikipedia (BN)',
    url: 'https://bn.wikipedia.org/wiki/Example_Bio',
    domain: 'bn.wikipedia.org',
    categoryHint: 'Other Web Source',
    publicationDate: '2025-01-01',
    extractedText: 'মোঃ মাহবুবুর রহমান বাংলাদেশের একজন প্রকৌশলী ও শিক্ষাবিদ ছিলেন।',
  };

  const staleRicePaper: RawRetrievedCandidate = {
    id: '',
    channel: 'OpenAlex',
    hasAbstract: true,
    originalTitle: 'Energy Utilization and Environmental Aspects of Rice Processing in Bangladesh',
    url: 'https://doi.org/10.1000/rice2009',
    domain: 'doi.org',
    categoryHint: 'Academic & Scientific',
    publicationDate: '2009',
    extractedText: 'Abstract: Biomass parboiling and rice mill thermal energy consumption in Bangladesh.',
  };

  const relevantSolar: RawRetrievedCandidate = {
    id: '',
    channel: 'OpenAlex',
    hasAbstract: true,
    originalTitle: 'Solar photovoltaic expansion and SREDA 2030 renewable target in Bangladesh',
    url: 'https://doi.org/10.1000/solar-bd-2024',
    domain: 'doi.org',
    categoryHint: 'Academic & Scientific',
    publicationDate: '2024',
    extractedText:
      'Abstract: An assessment of Bangladesh SREDA solar power policy targets for 2030, land scarcity, and rooftop solar adoption.',
  };

  const relevantNews: RawRetrievedCandidate = {
    id: '',
    channel: 'Google News RSS',
    hasAbstract: true,
    originalTitle: 'Bangladesh updates renewable energy and solar target under SREDA roadmap - The Daily Star',
    url: 'https://news.google.com/rss/articles/CBMiSolarBD',
    domain: 'thedailystar.net',
    categoryHint: 'Reputable Journalism',
    publicationDate: '2025-04-12',
    publisher: 'The Daily Star',
    extractedText:
      'Reported by The Daily Star on 2025-04-12. Officials discussed SREDA solar capacity targets toward 2030.',
  };

  const franceScore = scoreCandidateRelevance(noisyFrance, profile);
  const bioScore = scoreCandidateRelevance(noisyBio, profile);
  const riceScore = scoreCandidateRelevance(staleRicePaper, profile);
  const solarScore = scoreCandidateRelevance(relevantSolar, profile);

  assert.equal(franceScore.accepted, false);
  assert.equal(bioScore.accepted, false);
  assert.equal(riceScore.accepted, false);
  assert.equal(solarScore.accepted, true);
  assert.ok(solarScore.relevanceScore >= 60);

  const selection = selectRelevantSources(
    [noisyFrance, noisyBio, staleRicePaper, relevantSolar, relevantNews],
    profile,
    { maxSources: 10 }
  );

  assert.equal(selection.selected.length, 2);
  assert.equal(selection.rejectedCount, 3);
  assert.deepEqual(
    selection.selected.map((s) => s.id),
    ['S1', 'S2']
  );
});

test('Bangla query scoring matches both English academic abstracts and Bangla news via supplemental keywords', () => {
  const profile = buildQueryProfile(
    'বাংলাদেশে সৌরবিদ্যুৎ ও স্রেডার ২০৩০ লক্ষ্যমাত্রা',
    'bn',
    ['Bangladesh SREDA solar energy target 2030', 'সৌরবিদ্যুৎ স্রেডা বাংলাদেশ']
  );

  const enAcademic: RawRetrievedCandidate = {
    id: '',
    channel: 'OpenAlex',
    hasAbstract: true,
    originalTitle: 'Solar energy policy and SREDA targets in Bangladesh',
    url: 'https://doi.org/10.1000/sreda-en',
    domain: 'doi.org',
    categoryHint: 'Academic & Scientific',
    publicationDate: '2024',
    extractedText: 'Abstract: Evaluates SREDA solar power capacity roadmap and implementation barriers in Bangladesh.',
  };

  const bnNews: RawRetrievedCandidate = {
    id: '',
    channel: 'Google News RSS',
    hasAbstract: true,
    originalTitle: '২০৩০ সালের মধ্যে সৌরবিদ্যুৎ উৎপাদনের লক্ষ্য বাড়াল স্রেডা',
    url: 'https://news.google.com/rss/articles/CBMiBnSolar',
    domain: 'prothomalo.com',
    categoryHint: 'Reputable Journalism',
    publicationDate: '2025-03-01',
    publisher: 'Prothom Alo',
    extractedText: 'বাংলাদেশে সৌরবিদ্যুৎ ও নবায়নযোগ্য জ্বালানির লক্ষ্য নিয়ে স্রেডার নতুন পরিকল্পনা।',
  };

  const selection = selectRelevantSources([enAcademic, bnNews], profile, { maxSources: 10 });
  assert.equal(selection.selected.length, 2);
});

test('Broad-domain queries like "climate change" do not collapse to zero sources and explanatory science questions outrank pop-culture news', () => {
  const climateProfile = buildQueryProfile('climate change', 'en', ['climate change']);
  assert.ok(climateProfile.topicTerms.includes('climate'));

  const ipccWiki: RawRetrievedCandidate = {
    id: '',
    channel: 'Wikipedia',
    hasAbstract: true,
    originalTitle: 'Climate change — Wikipedia (EN)',
    url: 'https://en.wikipedia.org/wiki/Climate_change',
    domain: 'en.wikipedia.org',
    categoryHint: 'Other Web Source',
    publicationDate: '2026-12-01',
    extractedText: 'Present-day climate change includes global warming and its impacts on Earth weather patterns.',
  };
  const climateScore = scoreCandidateRelevance(ipccWiki, climateProfile);
  assert.equal(climateScore.accepted, true);

  const skyProfile = buildQueryProfile('Why is the sky blue?', 'en', ['sky blue']);
  const rayleighWiki: RawRetrievedCandidate = {
    id: '',
    channel: 'Wikipedia',
    hasAbstract: true,
    originalTitle: 'Diffuse sky radiation — Wikipedia (EN)',
    url: 'https://en.wikipedia.org/wiki/Diffuse_sky_radiation',
    domain: 'en.wikipedia.org',
    categoryHint: 'Other Web Source',
    publicationDate: '2026-12-01',
    extractedText:
      'Diffuse sky radiation is sunlight scattered by molecules in the atmosphere because of Rayleigh scattering, making the sky appear blue.',
  };
  const ferrariNews: RawRetrievedCandidate = {
    id: '',
    channel: 'Google News RSS',
    hasAbstract: true,
    originalTitle: 'Singer turns a Sky-Blue Ferrari into a Christmas love song - Daily News',
    url: 'https://news.google.com/rss/articles/CBMiFerrari',
    domain: 'dailynews.example',
    categoryHint: 'Reputable Journalism',
    publicationDate: '2026-12-11',
    extractedText: 'Reported by Daily News on 2026-12-11.',
  };
  const rayleighScore = scoreCandidateRelevance(rayleighWiki, skyProfile);
  const ferrariScore = scoreCandidateRelevance(ferrariNews, skyProfile);
  assert.equal(rayleighScore.accepted, true);
  assert.ok(rayleighScore.relevanceScore > ferrariScore.relevanceScore);
});
