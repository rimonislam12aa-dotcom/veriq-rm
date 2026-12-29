import type { Language } from '../types/veriq';

const BENGALI_CHAR_RE = /[\u0980-\u09FF]/g;
const LATIN_CHAR_RE = /[A-Za-z]/g;

/**
 * Automatically detects whether text is primarily Bengali or English.
 * Preserves the fallback language when input contains no decisive script characters.
 */
export function detectQueryLanguage(text: string, fallback: Language): Language {
  const value = text.trim();
  if (!value) return fallback;

  const bnMatches = value.match(BENGALI_CHAR_RE);
  const enMatches = value.match(LATIN_CHAR_RE);
  const bnCount = bnMatches ? bnMatches.length : 0;
  const enCount = enMatches ? enMatches.length : 0;

  if (bnCount === 0 && enCount === 0) return fallback;
  if (bnCount > 0 && enCount === 0) return 'bn';
  if (enCount > 0 && bnCount === 0) return 'en';

  return bnCount >= enCount ? 'bn' : 'en';
}
