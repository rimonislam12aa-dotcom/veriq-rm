import { Router } from 'express';
import { OFFLINE_EVALUATION_DATASET } from './services/evidence/evaluation/benchmarkDataset.js';
import { runOfflineEvaluation } from './services/evidence/evaluation/evaluationRunner.js';

export function createEvaluationApiRouter(): Router {
  const router = Router();

  router.get('/benchmark', async (_req, res) => {
    res.json({
      success: true,
      totalCases: OFFLINE_EVALUATION_DATASET.length,
      datasetVersion: '1.0.0',
      categories: [
        'established_true',
        'clearly_false',
        'misleading',
        'insufficient_evidence',
        'bengali',
        'time_sensitive',
      ],
      cases: OFFLINE_EVALUATION_DATASET.map((c) => ({
        id: c.id,
        category: c.category,
        claimText: c.claimText,
        claimLanguage: c.claimLanguage,
        expectedOutcome: c.expectedOutcome,
      })),
    });
  });

  router.post('/run', async (_req, res) => {
    try {
      const startTime = Date.now();
      const summary = await runOfflineEvaluation(OFFLINE_EVALUATION_DATASET);
      const executionTimeMs = Date.now() - startTime;
      res.json({
        success: true,
        executionTimeMs,
        summary,
      });
    } catch (err: any) {
      res.status(500).json({
        success: false,
        error: err.message || 'Evaluation run failed',
      });
    }
  });

  router.get('/health', async (_req, res) => {
    res.json({
      success: true,
      status: 'READY',
      engine: 'VERIQ Evidence Intelligence Service',
      mode: 'Isolated Evaluation Runtime',
      geminiConfigured: true,
      databaseIsolation: 'Neon Migration Test Isolated / In-Memory Fallback',
    });
  });

  return router;
}
