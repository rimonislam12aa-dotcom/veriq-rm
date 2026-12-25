import type {
  CalibrationBin,
  CalibrationEvaluationReport,
  EvaluationCaseResult,
} from './types.js';

const BIN_BOUNDARIES: Array<{ label: string; min: number; max: number }> = [
  { label: '0.0–0.2', min: 0.0, max: 0.2 },
  { label: '0.2–0.4', min: 0.2, max: 0.4 },
  { label: '0.4–0.6', min: 0.4, max: 0.6 },
  { label: '0.6–0.8', min: 0.6, max: 0.8 },
  { label: '0.8–1.0', min: 0.8, max: 1.01 },
];

function round4(n: number): number {
  return Number(n.toFixed(4));
}

/**
 * Evaluates uncalibrated heuristic confidence indicators against actual evaluation outcomes.
 *
 * CRITICAL:
 * - Never presents heuristic indicators as statistically calibrated probabilities.
 * - Does NOT alter existing confidence semantics or scores produced by the engine.
 * - Diagnostic Brier/ECE values measure alignment on the offline evaluation dataset only.
 */
export function evaluateCalibrationDiagnostics(
  results: EvaluationCaseResult[]
): CalibrationEvaluationReport {
  const n = results.length;
  if (n === 0) {
    return {
      isStatisticallyCalibratedProbability: false,
      calibrationStatus: 'uncalibrated_heuristic_diagnostic',
      evaluatedCaseCount: 0,
      diagnosticBrierScore: 0,
      diagnosticExpectedCalibrationError: 0,
      meanIndicatorWhenCorrect: 0,
      meanIndicatorWhenIncorrect: 0,
      discriminatesCorrectFromIncorrect: false,
      overconfidentFailureCount: 0,
      bins: BIN_BOUNDARIES.map((b) => ({
        label: b.label,
        minInclusive: b.min,
        maxExclusive: b.max,
        count: 0,
        meanIndicator: 0,
        empiricalAccuracy: 0,
        absoluteGap: 0,
      })),
      calibrationWarning:
        'No evaluation cases supplied. Heuristic indicators must never be presented as calibrated probabilities.',
      methodologyNote:
        'Diagnostic evaluation of uncalibrated VERIQ heuristic indicators (claimSupport.heuristicIndicator / 100).',
    };
  }

  let brierSum = 0;
  let overconfidentFailureCount = 0;
  const correctScores: number[] = [];
  const incorrectScores: number[] = [];

  for (const r of results) {
    const p = Math.min(1, Math.max(0, r.claimSupportIndicatorNormalized));
    const y = r.outcomeCorrect ? 1 : 0;
    brierSum += (p - y) * (p - y);
    if (r.outcomeCorrect) {
      correctScores.push(p);
    } else {
      incorrectScores.push(p);
      if (p >= 0.7) {
        overconfidentFailureCount += 1;
      }
    }
  }

  const bins: CalibrationBin[] = BIN_BOUNDARIES.map((b) => {
    const items = results.filter((r) => {
      const p = Math.min(1, Math.max(0, r.claimSupportIndicatorNormalized));
      return p >= b.min && p < b.max;
    });
    if (items.length === 0) {
      return {
        label: b.label,
        minInclusive: b.min,
        maxExclusive: b.max,
        count: 0,
        meanIndicator: 0,
        empiricalAccuracy: 0,
        absoluteGap: 0,
      };
    }
    const meanIndicator =
      items.reduce((sum, r) => sum + r.claimSupportIndicatorNormalized, 0) / items.length;
    const empiricalAccuracy =
      items.filter((r) => r.outcomeCorrect).length / items.length;
    return {
      label: b.label,
      minInclusive: b.min,
      maxExclusive: b.max,
      count: items.length,
      meanIndicator: round4(meanIndicator),
      empiricalAccuracy: round4(empiricalAccuracy),
      absoluteGap: round4(Math.abs(meanIndicator - empiricalAccuracy)),
    };
  });

  const ece = bins.reduce(
    (sum, bin) => sum + (bin.count / n) * bin.absoluteGap,
    0
  );

  const avg = (arr: number[]) =>
    arr.length === 0 ? 0 : arr.reduce((s, v) => s + v, 0) / arr.length;
  const meanCorrect = round4(avg(correctScores));
  const meanIncorrect = round4(avg(incorrectScores));

  return {
    isStatisticallyCalibratedProbability: false,
    calibrationStatus: 'uncalibrated_heuristic_diagnostic',
    evaluatedCaseCount: n,
    diagnosticBrierScore: round4(brierSum / n),
    diagnosticExpectedCalibrationError: round4(ece),
    meanIndicatorWhenCorrect: meanCorrect,
    meanIndicatorWhenIncorrect: meanIncorrect,
    discriminatesCorrectFromIncorrect:
      incorrectScores.length === 0 ? true : meanCorrect > meanIncorrect,
    overconfidentFailureCount,
    bins,
    calibrationWarning:
      'Existing VERIQ indicators are uncalibrated heuristic signals, NOT statistically valid probabilities of truth. True probability calibration requires fitting (e.g., Platt/isotonic scaling) on a large, independent, human-annotated benchmark corpus.',
    methodologyNote:
      'Computed diagnostic Brier score and ECE across fixed reliability bins strictly over the supplied offline dataset using claimSupport.heuristicIndicator / 100 without altering existing confidence semantics.',
  };
}
