import React, { useState, useEffect } from 'react';
import type { Language } from '../types/veriq';
import { apiUrl, parseJsonResponse } from '../utils/api';

export interface EvaluationDashboardViewProps {
  uiLanguage: Language;
  onBack: () => void;
}

interface EvaluationCaseResultItem {
  caseId: string;
  category: string;
  claimText: string;
  claimLanguage: string;
  expectedOutcome: string;
  actualOutcome: string;
  outcomeCorrect: boolean;
  confidenceScore: number;
  retrievedCount: number;
  latencyMs: number;
  citationIntegrity: boolean;
  rationale: string;
  citedUrls: string[];
}

interface EvaluationSummary {
  datasetName: string;
  totalCases: number;
  correctOutcomes: number;
  outcomeAccuracy: number;
  falseSupportRate: number;
  falseContradictionRate: number;
  crossLingualConsistency: number;
  citationIntegrityRate: number;
  independencePreservationRate: number;
  relationshipAccuracy: number;
  calibration: {
    diagnosticBrierScore: number;
    diagnosticExpectedCalibrationError: number;
    isStatisticallyCalibratedProbability: boolean;
    calibrationStatus: string;
  };
  caseResults: EvaluationCaseResultItem[];
}

export const EvaluationDashboardView: React.FC<EvaluationDashboardViewProps> = ({
  uiLanguage,
  onBack,
}) => {
  const isBn = uiLanguage === 'bn';
  const [loading, setLoading] = useState(false);
  const [summary, setSummary] = useState<EvaluationSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selectedCategory, setSelectedCategory] = useState<string>('all');
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [selectedCase, setSelectedCase] = useState<EvaluationCaseResultItem | null>(null);

  const runEvaluation = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(apiUrl('/api/v1/evaluation/run'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      });
      const data = await parseJsonResponse<{ success: boolean; summary: EvaluationSummary; error?: string }>(res, uiLanguage);
      if (!data.success || !data.summary) {
        throw new Error(data.error || 'Evaluation run failed');
      }
      setSummary(data.summary);
    } catch (err: any) {
      setError(err.message || 'Failed to execute evaluation benchmark');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void runEvaluation();
  }, []);

  const downloadJson = () => {
    if (!summary) return;
    const blob = new Blob([JSON.stringify(summary, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `veriq-evaluation-report-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const downloadCsv = () => {
    if (!summary || !summary.caseResults) return;
    const headers = ['Case ID', 'Category', 'Language', 'Claim', 'Expected', 'Actual', 'Correct', 'Confidence', 'Sources', 'Latency (ms)'];
    const rows = summary.caseResults.map((r) => [
      r.caseId,
      r.category,
      r.claimLanguage,
      `"${r.claimText.replace(/"/g, '""')}"`,
      r.expectedOutcome,
      r.actualOutcome,
      r.outcomeCorrect ? 'PASS' : 'FAIL',
      r.confidenceScore,
      r.retrievedCount,
      r.latencyMs,
    ]);
    const csvContent = [headers.join(','), ...rows.map((row) => row.join(','))].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `veriq-evaluation-summary-${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const filteredCases = summary?.caseResults.filter((c) => {
    const matchesCat = selectedCategory === 'all' || c.category === selectedCategory;
    const matchesSearch =
      c.claimText.toLowerCase().includes(searchTerm.toLowerCase()) ||
      c.caseId.toLowerCase().includes(searchTerm.toLowerCase());
    return matchesCat && matchesSearch;
  }) || [];

  return (
    <div className="veriq-eval-view p-6 max-w-7xl mx-auto space-y-6 text-white font-sans">
      {/* Top Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-white/10 pb-6">
        <div>
          <button
            type="button"
            onClick={onBack}
            className="text-xs uppercase tracking-wider text-emerald-400 font-semibold mb-2 hover:underline inline-flex items-center gap-1"
          >
            ← {isBn ? 'ফিরে যান' : 'Back to Investigation'}
          </button>
          <h1 className="text-3xl font-extrabold tracking-tight">
            {isBn ? 'ভেরিক লাইভ মূল্যায়ন ড্যাশবোর্ড' : 'VERIQ Live Engine Evaluation Dashboard'}
          </h1>
          <p className="text-sm text-gray-400 mt-1">
            {isBn
              ? 'বাস্তব প্রমাণ পুনরুদ্ধার, বিরোধ সনাক্তকরণ এবং ক্যালিব্রেটেড ফলাফলের দ্বিমুখী মূল্যায়ন।শিশসা ও তথ্য যাচাই।'
              : 'Reproducible benchmark execution measuring outcome accuracy, citation integrity, cross-lingual consistency, and calibration.'}
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => void runEvaluation()}
            disabled={loading}
            className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-medium rounded-lg text-sm transition shadow-lg flex items-center gap-2"
          >
            {loading ? (
              <span className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin" />
            ) : null}
            {isBn ? 'মূল্যায়ন পুনরায় চালান' : 'Run Benchmark Evaluation'}
          </button>
          {summary && (
            <>
              <button
                type="button"
                onClick={downloadJson}
                className="px-3 py-2 bg-white/10 hover:bg-white/20 text-white text-sm font-medium rounded-lg transition"
              >
                JSON
              </button>
              <button
                type="button"
                onClick={downloadCsv}
                className="px-3 py-2 bg-white/10 hover:bg-white/20 text-white text-sm font-medium rounded-lg transition"
              >
                CSV
              </button>
            </>
          )}
        </div>
      </div>

      {error && (
        <div className="p-4 bg-red-900/50 border border-red-500 text-red-200 rounded-lg text-sm">
          {error}
        </div>
      )}

      {/* Summary KPI Grid */}
      {summary && (
        <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-8 gap-4">
          <div className="bg-black/40 border border-white/10 p-4 rounded-xl">
            <div className="text-xs text-gray-400 uppercase font-semibold">Total Cases</div>
            <div className="text-2xl font-bold mt-1 text-white">{summary.totalCases}</div>
          </div>
          <div className="bg-black/40 border border-white/10 p-4 rounded-xl">
            <div className="text-xs text-gray-400 uppercase font-semibold">Accuracy</div>
            <div className="text-2xl font-bold mt-1 text-emerald-400">
              {(summary.outcomeAccuracy * 100).toFixed(1)}%
            </div>
          </div>
          <div className="bg-black/40 border border-white/10 p-4 rounded-xl">
            <div className="text-xs text-gray-400 uppercase font-semibold">Citation Integrity</div>
            <div className="text-2xl font-bold mt-1 text-blue-400">
              {(summary.citationIntegrityRate * 100).toFixed(1)}%
            </div>
          </div>
          <div className="bg-black/40 border border-white/10 p-4 rounded-xl">
            <div className="text-xs text-gray-400 uppercase font-semibold">False Support</div>
            <div className="text-2xl font-bold mt-1 text-amber-400">
              {(summary.falseSupportRate * 100).toFixed(1)}%
            </div>
          </div>
          <div className="bg-black/40 border border-white/10 p-4 rounded-xl">
            <div className="text-xs text-gray-400 uppercase font-semibold">EN/BN Consistency</div>
            <div className="text-2xl font-bold mt-1 text-purple-400">
              {(summary.crossLingualConsistency * 100).toFixed(1)}%
            </div>
          </div>
          <div className="bg-black/40 border border-white/10 p-4 rounded-xl">
            <div className="text-xs text-gray-400 uppercase font-semibold">Brier Score</div>
            <div className="text-2xl font-bold mt-1 text-cyan-400">
              {summary.calibration.diagnosticBrierScore.toFixed(3)}
            </div>
          </div>
          <div className="bg-black/40 border border-white/10 p-4 rounded-xl">
            <div className="text-xs text-gray-400 uppercase font-semibold">ECE</div>
            <div className="text-2xl font-bold mt-1 text-indigo-400">
              {summary.calibration.diagnosticExpectedCalibrationError.toFixed(3)}
            </div>
          </div>
          <div className="bg-black/40 border border-white/10 p-4 rounded-xl">
            <div className="text-xs text-gray-400 uppercase font-semibold">Calibration</div>
            <div className="text-xs font-semibold mt-2 px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 inline-block">
              {summary.calibration.calibrationStatus}
            </div>
          </div>
        </div>
      )}

      {/* Filters & Search */}
      <div className="flex flex-col md:flex-row items-center justify-between gap-4 bg-black/30 p-4 rounded-xl border border-white/10">
        <div className="flex flex-wrap items-center gap-2 w-full md:w-auto">
          {['all', 'direct_support', 'direct_refutation', 'conflicting_sources', 'insufficient_evidence', 'missing_excerpt', 'duplicate_sources'].map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => setSelectedCategory(cat)}
              className={`px-3 py-1.5 text-xs font-medium rounded-lg transition ${
                selectedCategory === cat ? 'bg-emerald-600 text-white' : 'bg-white/5 text-gray-300 hover:bg-white/10'
              }`}
            >
              {cat.replace('_', ' ').toUpperCase()}
            </button>
          ))}
        </div>
        <div className="w-full md:w-72">
          <input
            type="text"
            placeholder={isBn ? 'দাবি বা আইডি খুঁজুন...' : 'Search claim or case ID...'}
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full px-3 py-2 bg-black/50 border border-white/10 rounded-lg text-sm text-white placeholder-gray-500 focus:outline-none focus:border-emerald-500"
          />
        </div>
      </div>

      {/* Results Table */}
      <div className="bg-black/40 border border-white/10 rounded-xl overflow-hidden shadow-xl">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-white/10 bg-white/5 text-gray-400 uppercase text-xs">
                <th className="p-4">ID & Category</th>
                <th className="p-4">Claim Text</th>
                <th className="p-4">Language</th>
                <th className="p-4">Expected</th>
                <th className="p-4">Actual</th>
                <th className="p-4">Status</th>
                <th className="p-4">Confidence</th>
                <th className="p-4">Sources</th>
                <th className="p-4">Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5">
              {loading && !summary ? (
                <tr>
                  <td colSpan={9} className="p-8 text-center text-gray-400">
                    Executing evaluation benchmark across evidence intelligence pipeline...
                  </td>
                </tr>
              ) : filteredCases.length === 0 ? (
                <tr>
                  <td colSpan={9} className="p-8 text-center text-gray-400">
                    No evaluation cases match the filter.
                  </td>
                </tr>
              ) : (
                filteredCases.map((c) => (
                  <tr
                    key={c.caseId}
                    onClick={() => setSelectedCase(c)}
                    className="hover:bg-white/5 cursor-pointer transition"
                  >
                    <td className="p-4 font-mono text-xs text-gray-300">
                      <div className="font-semibold text-white">{c.caseId}</div>
                      <div className="text-gray-500">{c.category}</div>
                    </td>
                    <td className="p-4 max-w-xs truncate text-gray-200" title={c.claimText}>
                      {c.claimText}
                    </td>
                    <td className="p-4 uppercase text-xs font-semibold text-gray-400">
                      {c.claimLanguage}
                    </td>
                    <td className="p-4 font-medium text-blue-400">{c.expectedOutcome}</td>
                    <td className="p-4 font-medium text-emerald-400">{c.actualOutcome}</td>
                    <td className="p-4">
                      <span
                        className={`px-2 py-1 rounded text-xs font-semibold ${
                          c.outcomeCorrect ? 'bg-emerald-500/20 text-emerald-300' : 'bg-red-500/20 text-red-300'
                        }`}
                      >
                        {c.outcomeCorrect ? 'PASS' : 'FAIL'}
                      </span>
                    </td>
                    <td className="p-4 font-mono">{(c.confidenceScore * 100).toFixed(0)}%</td>
                    <td className="p-4 font-mono">{c.retrievedCount}</td>
                    <td className="p-4 font-mono text-gray-400">{c.latencyMs}ms</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Case Detail Modal */}
      {selectedCase && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-gray-900 border border-white/20 rounded-2xl max-w-2xl w-full p-6 space-y-4 shadow-2xl relative">
            <button
              type="button"
              onClick={() => setSelectedCase(null)}
              className="absolute top-4 right-4 text-gray-400 hover:text-white text-lg font-bold"
            >
              ✕
            </button>
            <div className="flex items-center gap-2">
              <span className="font-mono text-xs px-2 py-0.5 rounded bg-white/10 text-gray-300">
                {selectedCase.caseId}
              </span>
              <span className="text-xs uppercase text-emerald-400 font-semibold">{selectedCase.category}</span>
            </div>
            <h2 className="text-xl font-bold text-white">{selectedCase.claimText}</h2>
            <div className="grid grid-cols-2 gap-4 bg-black/40 p-4 rounded-xl border border-white/10 text-sm">
              <div>
                <span className="text-gray-400 text-xs uppercase block">Expected Outcome</span>
                <span className="font-semibold text-blue-400">{selectedCase.expectedOutcome}</span>
              </div>
              <div>
                <span className="text-gray-400 text-xs uppercase block">Actual Outcome</span>
                <span className="font-semibold text-emerald-400">{selectedCase.actualOutcome}</span>
              </div>
              <div>
                <span className="text-gray-400 text-xs uppercase block">Confidence Score</span>
                <span className="font-mono">{(selectedCase.confidenceScore * 100).toFixed(1)}%</span>
              </div>
              <div>
                <span className="text-gray-400 text-xs uppercase block">Citation Integrity</span>
                <span className={selectedCase.citationIntegrity ? 'text-emerald-400 font-semibold' : 'text-red-400 font-semibold'}>
                  {selectedCase.citationIntegrity ? 'Valid (Trusted Sources)' : 'Invalid'}
                </span>
              </div>
            </div>
            <div>
              <h3 className="text-xs uppercase tracking-wider text-gray-400 font-semibold mb-1">Execution Rationale</h3>
              <p className="text-sm text-gray-300 bg-black/30 p-3 rounded-lg border border-white/5 font-mono">
                {selectedCase.rationale}
              </p>
            </div>
            {selectedCase.citedUrls.length > 0 && (
              <div>
                <h3 className="text-xs uppercase tracking-wider text-gray-400 font-semibold mb-1">Cited Source URLs</h3>
                <ul className="space-y-1 text-xs font-mono text-emerald-400">
                  {selectedCase.citedUrls.map((u, idx) => (
                    <li key={idx} className="truncate">
                      <a href={u} target="_blank" rel="noreferrer" className="hover:underline">
                        {u}
                      </a>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <div className="flex justify-end pt-2">
              <button
                type="button"
                onClick={() => setSelectedCase(null)}
                className="px-4 py-2 bg-white/10 hover:bg-white/20 text-white text-sm font-medium rounded-lg transition"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
