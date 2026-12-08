import React from 'react';
import Image from 'next/image';

interface Str8LogoProps {
  className?: string;
  size?: 'sm' | 'md' | 'lg';
  variant?: 'dark' | 'white';
}

export function Str8Logo({
  className = '',
  size = 'sm',
  variant = 'dark',
}: Str8LogoProps) {
  const isWhite = variant === 'white';
  const src = isWhite ? '/images/str8-logo-white.png' : '/images/str8-logo-dark.png';
  const intrinsicWidth = isWhite ? 1376 : 1174;
  const intrinsicHeight = isWhite ? 526 : 380;

  const heightClass =
    size === 'lg' ? 'h-[92px]' : size === 'md' ? 'h-[30px]' : 'h-[22px]';

  return (
    <Image
      src={src}
      alt="str8 - Streamlined Trigger & Response"
      width={intrinsicWidth}
      height={intrinsicHeight}
      priority
      unoptimized
      className={`${heightClass} w-auto select-none ${className}`.trim()}
    />
  );
}
