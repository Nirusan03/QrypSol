import type { ReactNode } from 'react';

/** The drawing from src/ui/theme.ts. A test compares the two. */
export const Logo = ({ className }: { className: string }): ReactNode => (
  <svg viewBox="0 0 32 32" className={`${className} text-[#fff]`} aria-hidden="true">
    <rect width="32" height="32" rx="7.5" fill="#1450d8" />
    <circle cx="16" cy="15" r="7.8" fill="none" stroke="currentColor" strokeWidth="3.2" />
    <circle cx="16" cy="13.4" r="2.1" fill="currentColor" />
    <path d="M16 13.4v4.2" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" />
    <path d="M20.6 20.4l3.8 4" stroke="currentColor" strokeWidth="3.2" strokeLinecap="round" />
  </svg>
);
