import React from 'react';

interface Str8MarkProps {
  className?: string;
  size?: number;
  color?: string;
}

/**
 * Ikon geometris str8: pita S heksagonal ditembus panah diagonal ke kanan atas.
 */
export function Str8Mark({
  className = 'w-6 h-6',
  size,
  color = 'currentColor',
}: Str8MarkProps) {
  return (
    <svg
      className={className}
      width={size}
      height={size}
      viewBox="0 0 44 44"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
    >
      {/* Rangka S heksagonal */}
      <path
        d="M32 13.5V8.8L22 3L12 8.8V16.2L32 27.8V35.2L22 41L12 35.2V30.5"
        stroke={color}
        strokeWidth="3.3"
        strokeLinecap="square"
        strokeLinejoin="miter"
      />
      {/* Ekor panah kiri bawah (berhenti sebelum tulang tengah S) */}
      <path
        d="M4.2 32.3L17.4 24.7"
        stroke={color}
        strokeWidth="3.3"
        strokeLinecap="butt"
      />
      {/* Batang panah kanan atas */}
      <path
        d="M26.6 19.3L36.2 13.8"
        stroke={color}
        strokeWidth="3.3"
        strokeLinecap="butt"
      />
      {/* Ujung panah */}
      <polygon points="42.2,10.3 33.4,10.2 37.9,18.0" fill={color} />
    </svg>
  );
}

interface Str8LogoProps {
  className?: string;
  size?: 'sm' | 'md' | 'lg';
  iconColor?: string;
  showTagline?: boolean;
}

export function Str8Logo({
  className = 'text-[#1A1C21]',
  size = 'sm',
  iconColor = '#1D74F5',
  showTagline = false,
}: Str8LogoProps) {
  const dims =
    size === 'lg'
      ? { mark: 'w-12 h-12', text: 'text-[42px]', gap: 'gap-3', tagline: 'text-[13px]' }
      : size === 'md'
        ? { mark: 'w-7 h-7', text: 'text-[22px]', gap: 'gap-2', tagline: 'text-[11px]' }
        : { mark: 'w-[22px] h-[22px]', text: 'text-[18px]', gap: 'gap-1.5', tagline: 'text-[10px]' };

  return (
    <span className={`inline-flex items-center ${dims.gap} select-none ${className}`}>
      <Str8Mark className={`${dims.mark} shrink-0`} color={iconColor} />
      <span className="flex flex-col leading-none">
        <span className={`${dims.text} font-bold tracking-[-0.03em] leading-none`}>
          str8
        </span>
        {showTagline && (
          <span className={`${dims.tagline} font-normal tracking-[0.01em] opacity-95 mt-1`}>
            Streamlined Trigger &amp; Response
          </span>
        )}
      </span>
    </span>
  );
}
