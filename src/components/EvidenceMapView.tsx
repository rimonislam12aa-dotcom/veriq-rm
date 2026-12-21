import React, { useMemo, useState } from 'react';
import { TRANSLATIONS } from '../i18n/translations';
import type { EvidenceMapNode, Language, VerifiedSource } from '../types/veriq';

interface EvidenceMapViewProps {
  uiLanguage: Language;
  nodes: EvidenceMapNode[];
  edges: Array<{
    from: string;
    to: string;
    relation: 'supports' | 'contradicts' | 'qualifies' | 'investigates' | 'gap';
    label: string;
  }>;
  sources: VerifiedSource[];
  onSelectSourceIds: (sourceIds: string[]) => void;
}

interface PositionedNode {
  node: EvidenceMapNode;
  x: number;
  y: number;
  w: number;
  h: number;
}

const NODE_COLORS: Record<
  EvidenceMapNode['type'],
  { bg: string; border: string; text: string; accent: string }
> = {
  main_claim: {
    bg: '#101B33',
    border: '#101B33',
    text: '#FFFFFF',
    accent: '#16C7B7',
  },
  supporting: {
    bg: '#FFFFFF',
    border: '#0D8A7E',
    text: '#101B33',
    accent: '#0D8A7E',
  },
  contradicting: {
    bg: '#FFFFFF',
    border: '#B45309',
    text: '#101B33',
    accent: '#B45309',
  },
  research: {
    bg: '#F2F5F9',
    border: '#334155',
    text: '#101B33',
    accent: '#334155',
  },
  unresolved: {
    bg: '#F2F5F9',
    border: '#64748B',
    text: '#101B33',
    accent: '#64748B',
  },
};

function truncateLabel(text: string, maxLen = 42): string {
  if (text.length <= maxLen) return text;
  return text.slice(0, maxLen - 1) + '…';
}

export const EvidenceMapView: React.FC<EvidenceMapViewProps> = ({
  uiLanguage,
  nodes,
  edges,
  sources,
  onSelectSourceIds,
}) => {
  const t = TRANSLATIONS[uiLanguage];
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(
    nodes.find((n) => n.type === 'main_claim')?.id ?? nodes[0]?.id ?? null
  );

  const sourceMap = useMemo(() => new Map(sources.map((s) => [s.id, s])), [sources]);

  const layout = useMemo(() => {
    const mainNodes = nodes.filter((n) => n.type === 'main_claim');
    const supNodes = nodes.filter((n) => n.type === 'supporting');
    const conNodes = nodes.filter((n) => n.type === 'contradicting');
    const resNodes = nodes.filter((n) => n.type === 'research');
    const gapNodes = nodes.filter((n) => n.type === 'unresolved');

    const positioned: PositionedNode[] = [];
    const nodeW = 220;
    const nodeH = 66;

    // Main claim centered near top
    mainNodes.forEach((node, idx) => {
      positioned.push({
        node,
        x: 340,
        y: 26 + idx * 82,
        w: 240,
        h: 70,
      });
    });

    // Supporting column on left
    supNodes.forEach((node, idx) => {
      positioned.push({
        node,
        x: 24,
        y: 120 + idx * 86,
        w: nodeW,
        h: nodeH,
      });
    });

    // Contradicting column on right
    conNodes.forEach((node, idx) => {
      positioned.push({
        node,
        x: 676,
        y: 120 + idx * 86,
        w: nodeW,
        h: nodeH,
      });
    });

    // Lower row: research + unresolved
    const lowerNodes = [...resNodes, ...gapNodes];
    const sideRows = Math.max(supNodes.length, conNodes.length, 1);
    const lowerStartY = 140 + sideRows * 86;

    lowerNodes.forEach((node, idx) => {
      const col = idx % 3;
      const row = Math.floor(idx / 3);
      const x = 44 + col * 290;
      positioned.push({
        node,
        x,
        y: lowerStartY + row * 84,
        w: 240,
        h: nodeH,
      });
    });

    const lowerRows = Math.ceil(lowerNodes.length / 3);
    const svgHeight = Math.max(380, lowerStartY + lowerRows * 84 + 30);

    const posMap = new Map(positioned.map((p) => [p.node.id, p]));
    return { positioned, posMap, svgHeight };
  }, [nodes]);

  const selectedNode = useMemo(
    () => nodes.find((n) => n.id === selectedNodeId) ?? null,
    [nodes, selectedNodeId]
  );

  const handleSelectNode = (node: EvidenceMapNode) => {
    setSelectedNodeId(node.id);
    onSelectSourceIds(node.sourceIds);
  };

  if (nodes.length === 0) {
    return null;
  }

  return (
    <section
      aria-labelledby="evidence-map-heading"
      className="p-6 bg-white rounded-lg border border-slate-200"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-slate-200">
        <div>
          <h2 id="evidence-map-heading" className="text-lg font-bold text-[#101B33]">
            {t.report.evidenceMapHeading}
          </h2>
          <p className="mt-1 text-sm text-slate-600">{t.report.evidenceMapSubtitle}</p>
        </div>

        {/* Clean text legend (no pill spam) */}
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-slate-600">
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-xs bg-[#101B33] inline-block" />
            <span>{t.mapTypes.main_claim}</span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-xs bg-[#0D8A7E] inline-block" />
            <span>{t.mapTypes.supporting}</span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-xs bg-[#B45309] inline-block" />
            <span>{t.mapTypes.contradicting}</span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-xs bg-[#64748B] inline-block" />
            <span>{t.mapTypes.unresolved}</span>
          </span>
        </div>
      </div>

      {/* Desktop Interactive SVG Graph */}
      <div className="hidden md:block mt-5 bg-[#F2F5F9] rounded-lg border border-slate-200 overflow-x-auto">
        <svg
          viewBox={`0 0 920 ${layout.svgHeight}`}
          className="w-full h-auto min-w-[740px] block"
          role="img"
          aria-label={t.report.evidenceMapHeading}
        >
          <defs>
            <marker
              id="veriq-arrow"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748B" />
            </marker>
            <marker
              id="veriq-arrow-active"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#101B33" />
            </marker>
          </defs>

          {/* Verified Edges Only */}
          {edges.map((edge, idx) => {
            const fromPos = layout.posMap.get(edge.from);
            const toPos = layout.posMap.get(edge.to);
            if (!fromPos || !toPos) return null;

            const x1 = fromPos.x + fromPos.w / 2;
            const y1 = fromPos.y + fromPos.h / 2;
            const x2 = toPos.x + toPos.w / 2;
            const y2 = toPos.y + toPos.h / 2;
            const midX = (x1 + x2) / 2;
            const midY = (y1 + y2) / 2;
            const isHighlighted =
              selectedNodeId === edge.from || selectedNodeId === edge.to;

            const strokeColor =
              edge.relation === 'supports'
                ? '#0D8A7E'
                : edge.relation === 'contradicts'
                  ? '#B45309'
                  : edge.relation === 'gap'
                    ? '#64748B'
                    : '#475569';

            return (
              <g key={`${edge.from}-${edge.to}-${idx}`}>
                <path
                  d={`M ${x1} ${y1} Q ${midX} ${y1} ${x2} ${y2}`}
                  fill="none"
                  stroke={isHighlighted ? strokeColor : '#CBD5E1'}
                  strokeWidth={isHighlighted ? 2.2 : 1.4}
                  strokeDasharray={edge.relation === 'gap' ? '5 4' : undefined}
                  markerEnd={
                    isHighlighted ? 'url(#veriq-arrow-active)' : 'url(#veriq-arrow)'
                  }
                />
                {isHighlighted && edge.label && (
                  <g transform={`translate(${midX}, ${midY})`}>
                    <rect
                      x={-54}
                      y={-10}
                      width={108}
                      height={18}
                      rx={3}
                      fill="#FFFFFF"
                      stroke="#CBD5E1"
                      strokeWidth={1}
                    />
                    <text
                      textAnchor="middle"
                      y={3}
                      fontSize={9.5}
                      fontWeight={600}
                      fill="#101B33"
                    >
                      {truncateLabel(edge.label, 20)}
                    </text>
                  </g>
                )}
              </g>
            );
          })}

          {/* Nodes */}
          {layout.positioned.map(({ node, x, y, w, h }) => {
            const palette = NODE_COLORS[node.type];
            const isSelected = selectedNodeId === node.id;

            return (
              <g
                key={node.id}
                transform={`translate(${x}, ${y})`}
                onClick={() => handleSelectNode(node)}
                className="cursor-pointer"
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    handleSelectNode(node);
                  }
                }}
              >
                <rect
                  width={w}
                  height={h}
                  rx={6}
                  fill={isSelected && node.type !== 'main_claim' ? '#FFFBEB' : palette.bg}
                  stroke={isSelected ? '#F5B942' : palette.border}
                  strokeWidth={isSelected ? 2.5 : 1.2}
                />
                <text
                  x={12}
                  y={19}
                  fontSize={10}
                  fontWeight={600}
                  fill={node.type === 'main_claim' ? '#16C7B7' : palette.accent}
                >
                  {t.mapTypes[node.type]}
                  {node.sourceIds.length > 0 ? ` · ${node.sourceIds.join(', ')}` : ''}
                </text>
                <text
                  x={12}
                  y={38}
                  fontSize={12}
                  fontWeight={600}
                  fill={palette.text}
                >
                  {truncateLabel(node.label, 30)}
                </text>
                <text
                  x={12}
                  y={54}
                  fontSize={10.5}
                  fill={node.type === 'main_claim' ? '#CBD5E1' : '#475569'}
                >
                  {truncateLabel(node.summary, 36)}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Mobile Clean Interactive Relationship List */}
      <div className="md:hidden mt-4 space-y-2.5">
        {nodes.map((node) => {
          const isSelected = selectedNodeId === node.id;
          return (
            <button
              key={node.id}
              type="button"
              onClick={() => handleSelectNode(node)}
              className={`w-full text-left p-3.5 rounded-lg border transition-colors cursor-pointer ${
                isSelected
                  ? 'bg-[#F5B942]/15 border-[#F5B942]'
                  : 'bg-[#F2F5F9] border-slate-200'
              }`}
            >
              <div className="text-xs font-semibold text-[#0D8A7E]">
                {t.mapTypes[node.type]}
                {node.sourceIds.length > 0 ? ` · ${node.sourceIds.join(', ')}` : ''}
              </div>
              <div className="mt-1 text-sm font-semibold text-[#101B33]">{node.label}</div>
            </button>
          );
        })}
      </div>

      {/* Selected Node Inspector */}
      {selectedNode && (
        <div className="mt-4 p-4 bg-[#F5B942]/15 border border-[#F5B942] rounded-lg">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-semibold text-[#101B33]">
            <span>
              {t.mapTypes[selectedNode.type]} · {selectedNode.label}
            </span>
            {selectedNode.sourceIds.length > 0 && (
              <span className="font-mono tabular-nums">
                {t.report.citedSourcesLabel}: {selectedNode.sourceIds.join(', ')}
              </span>
            )}
          </div>
          <p className="mt-1.5 text-sm text-[#101B33] leading-relaxed">
            {selectedNode.summary}
          </p>

          {selectedNode.sourceIds.length > 0 && (
            <div className="mt-2.5 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-700">
              {selectedNode.sourceIds.map((sid) => {
                const src = sourceMap.get(sid);
                if (!src) return null;
                return (
                  <span key={sid}>
                    <span className="font-mono font-semibold text-[#101B33]">[{sid}]</span>{' '}
                    {src.originalTitle} ({src.domain})
                  </span>
                );
              })}
            </div>
          )}
        </div>
      )}
    </section>
  );
};
