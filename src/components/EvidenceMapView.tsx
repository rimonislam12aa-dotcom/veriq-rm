import React, { useState } from 'react';
import { TRANSLATIONS } from '../i18n/translations';
import type { EvidenceMapNode, InvestigationReport, Language } from '../types/veriq';

interface EvidenceMapViewProps {
  uiLanguage: Language;
  evidenceMap: InvestigationReport['evidenceMap'];
  onSelectSourceIds: (sourceIds: string[]) => void;
}

function getNodeColors(type: EvidenceMapNode['type']): {
  border: string;
  accent: string;
} {
  switch (type) {
    case 'main_claim':
      return { border: '#7cc4c2', accent: '#a9d6d2' };
    case 'supporting':
      return { border: '#8fc99a', accent: '#8fc99a' };
    case 'contradicting':
      return { border: '#e5a3a3', accent: '#e5a3a3' };
    case 'research':
      return { border: '#7cc4c2', accent: '#7cc4c2' };
    case 'unresolved':
      return { border: '#e2c084', accent: '#e2c084' };
    default:
      return { border: '#2c383f', accent: '#9daab2' };
  }
}

export const EvidenceMapView: React.FC<EvidenceMapViewProps> = ({
  uiLanguage,
  evidenceMap,
  onSelectSourceIds,
}) => {
  const t = TRANSLATIONS[uiLanguage];
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const nodes = evidenceMap?.nodes ?? [];
  const edges = evidenceMap?.edges ?? [];
  if (nodes.length === 0) return null;

  const selectedNode = nodes.find((n) => n.id === selectedNodeId) ?? null;

  return (
    <div className="veriq-more">
      <h4>{t.report.evidenceMapHeading}</h4>
      <p className="veriq-note" style={{ marginTop: 4, padding: 0 }}>
        {t.report.evidenceMapSubtitle}
      </p>

      <div style={{ marginTop: 10, display: 'grid', gap: 8 }}>
        {nodes.map((node) => {
          const colors = getNodeColors(node.type);
          const isSelected = selectedNodeId === node.id;
          return (
            <button
              key={node.id}
              type="button"
              onClick={() => {
                setSelectedNodeId(isSelected ? null : node.id);
                if (node.sourceIds.length > 0) {
                  onSelectSourceIds(node.sourceIds);
                }
              }}
              style={{
                textAlign: 'left',
                padding: '10px 12px',
                borderRadius: 10,
                border: `1px solid ${isSelected ? colors.accent : colors.border}`,
                background: isSelected ? 'rgba(124,196,194,0.1)' : '#141a1f',
              }}
            >
              <div style={{ fontSize: 13.5, fontWeight: 700, color: colors.accent }}>
                {node.label}
              </div>
              <div style={{ fontSize: 12.5, color: '#bcc7cd', marginTop: 3, lineHeight: 1.5 }}>
                {node.summary}
              </div>
              {node.sourceIds.length > 0 && (
                <div style={{ fontSize: 11.5, color: '#9daab2', marginTop: 4 }}>
                  {node.sourceIds.join(', ')}
                </div>
              )}
            </button>
          );
        })}
      </div>

      {edges.length > 0 && (
        <div style={{ marginTop: 10, fontSize: 12, color: '#9daab2', display: 'grid', gap: 4 }}>
          {edges.map((edge, idx) => (
            <div key={idx}>
              {edge.from} → {edge.to}: {edge.label}
            </div>
          ))}
        </div>
      )}

      {selectedNode && selectedNode.sourceIds.length > 0 && (
        <p className="veriq-note" style={{ marginTop: 8, padding: 0, color: '#7cc4c2' }}>
          {uiLanguage === 'bn'
            ? `নির্বাচিত সূত্র: ${selectedNode.sourceIds.join(', ')}`
            : `Selected sources: ${selectedNode.sourceIds.join(', ')}`}
        </p>
      )}
    </div>
  );
};
