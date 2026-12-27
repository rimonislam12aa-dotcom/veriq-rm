import React from 'react';

interface VeriqLogoProps {
  variant?: 'light' | 'dark';
  size?: 'sm' | 'md' | 'lg';
  showWordmark?: boolean;
}

export const VeriqLogo: React.FC<VeriqLogoProps> = ({
  variant = 'dark',
  size = 'md',
  showWordmark = true,
}) => {
  const iconDims =
    size === 'sm' ? 'w-7 h-7' : size === 'lg' ? 'w-11 h-11' : 'w-8 h-8';
  const textSize =
    size === 'sm' ? 'text-lg' : size === 'lg' ? 'text-2xl sm:text-[26px]' : 'text-xl';

  const primaryFill = variant === 'dark' ? '#FFFFFF' : '#101B33';
  const wordmarkColor = variant === 'dark' ? 'text-white' : 'text-[#101B33]';

  return (
    <span className="inline-flex items-center gap-2.5 select-none whitespace-nowrap shrink-0">
      <svg
        viewBox="0 0 40 40"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className={iconDims}
        aria-hidden="true"
      >
        {/* Outer architectural V prism */}
        <path
          d="M6.5 8.5L18.2 33.5H21.8L33.5 8.5H27.8L20 26.2L12.2 8.5H6.5Z"
          fill={primaryFill}
        />
        {/* Inner precision verification wedge */}
        <path d="M16.2 8.5L20 17.4L23.8 8.5H16.2Z" fill="#16C7B7" />
        {/* Evidence fulcrum anchor */}
        <rect x="18.2" y="34.5" width="3.6" height="2.4" rx="0.6" fill="#F5B942" />
      </svg>

      {showWordmark && (
        <span
          className={`font-bold tracking-[0.16em] leading-none ${textSize} ${wordmarkColor}`}
          style={{ fontFamily: '"Inter", sans-serif' }}
        >
          VERIQ
        </span>
      )}
    </span>
  );
};

interface VeriqSearchVIconProps {
  className?: string;
  accent?: 'teal' | 'cyan' | 'dark';
}

/**
 * Signature V-shaped search emblem matching the VERIQ architectural prism.
 * Used inside search inputs and controls instead of a generic magnifying glass.
 */
export const VeriqSearchVIcon: React.FC<VeriqSearchVIconProps> = ({
  className = 'w-5 h-5',
  accent = 'teal',
}) => {
  const outerFill = accent === 'dark' ? '#080D14' : accent === 'cyan' ? '#55DFF0' : '#FFFFFF';
  const wedgeFill = accent === 'dark' ? '#0D8A7E' : '#16C7B7';
  const anchorFill = accent === 'dark' ? '#101B33' : '#F5B942';

  return (
    <svg
      viewBox="0 0 40 40"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <path
        d="M6.5 8.5L18.2 33.5H21.8L33.5 8.5H27.8L20 26.2L12.2 8.5H6.5Z"
        fill={outerFill}
      />
      <path d="M16.2 8.5L20 17.4L23.8 8.5H16.2Z" fill={wedgeFill} />
      <rect x="18.2" y="34.5" width="3.6" height="2.4" rx="0.6" fill={anchorFill} />
    </svg>
  );
};
