/**
 * Detects whether the supplied text is Bengali ('bn') or English ('en').
 * Framework- and SDK-independent helper extracted from server/gemini.ts.
 */
export function detectLanguage(text: string): 'bn' | 'en' {
  const bengaliMatches = text.match(/[\u0980-\u09FF]/g);
  return bengaliMatches && bengaliMatches.length >= 2 ? 'bn' : 'en';
}
