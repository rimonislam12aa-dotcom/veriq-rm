import assert from 'node:assert/strict';
import test from 'node:test';
import { detectLanguage as geminiDetectLanguage } from '../server/gemini.js';
import { extractStructuredClaim } from '../server/services/evidence/claimExtractor.js';
import { detectLanguage } from '../server/utils/language.js';

test('detectLanguage identifies Bengali text as bn', () => {
  assert.equal(detectLanguage('বাংলাদেশে সৌর বিদ্যুৎ উৎপাদন বেড়েছে।'), 'bn');
  assert.equal(detectLanguage('ঢাকা'), 'bn');
});

test('detectLanguage identifies English text as en', () => {
  assert.equal(detectLanguage('Solar power capacity increased in Bangladesh.'), 'en');
  assert.equal(detectLanguage('evidence verification'), 'en');
});

test('detectLanguage handles mixed Bengali-English and >= 2 character boundary', () => {
  // >= 2 Bengali Unicode characters (U+0980..U+09FF) -> 'bn'
  assert.equal(detectLanguage('Bangladesh বাংলাদেশে solar energy 2025'), 'bn');
  assert.equal(detectLanguage('কো'), 'bn');
  assert.equal(detectLanguage('aকbখc'), 'bn');
  assert.equal(detectLanguage('২০'), 'bn'); // Bengali digits lie inside U+0980..U+09FF

  // 0 or 1 Bengali Unicode character -> 'en'
  assert.equal(detectLanguage('Bangladesh solar ক 2025'), 'en');
  assert.equal(detectLanguage('ক'), 'en');
});

test('detectLanguage handles empty, whitespace, numbers, and punctuation inputs', () => {
  assert.equal(detectLanguage(''), 'en');
  assert.equal(detectLanguage('   \n\t  '), 'en');
  assert.equal(detectLanguage('1234567890 !@#$%^&*()'), 'en');
});

test('server/gemini.ts re-exports the exact same detectLanguage function for backward compatibility', () => {
  assert.equal(geminiDetectLanguage, detectLanguage);
  assert.equal(geminiDetectLanguage('বাংলা পরীক্ষা'), 'bn');
  assert.equal(geminiDetectLanguage('English check'), 'en');
});

test('extractStructuredClaim auto-detects language using server/utils/language.ts and respects override', () => {
  const bnClaim = extractStructuredClaim('বাংলাদেশে ২০২৪ সালে মুদ্রাস্ফীতি কমেছে।');
  assert.equal(bnClaim.language, 'bn');

  const enClaim = extractStructuredClaim('Inflation eased in Bangladesh in 2024.');
  assert.equal(enClaim.language, 'en');

  const overridden = extractStructuredClaim('Inflation eased in Bangladesh in 2024.', {
    language: 'bn',
  });
  assert.equal(overridden.language, 'bn');
});
