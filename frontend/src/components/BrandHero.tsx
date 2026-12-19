import type { ReactNode } from 'react';

export const HERO_EYEBROW = 'PRODUCTION RELIABILITY PLATFORM — LIVE WORKFLOW';
export const HERO_HEADLINE = 'From incident to verified change.';
export const HERO_TAGLINE = 'SentinelOS recommends. Engineers release.';

interface BrandHeroProps {
  children?: ReactNode;
  actions?: ReactNode;
  aside?: ReactNode;
}

export function BrandHero({ children, actions, aside }: BrandHeroProps) {
  return (
    <section
      className="hero-shell px-5 py-6 sm:px-7 sm:py-7"
      aria-label="SentinelOS live workflow"
    >
      <div className="relative z-10 flex flex-col gap-6 lg:flex-row lg:items-start lg:justify-between">
        <div className="min-w-0 max-w-3xl">
          <span className="eyebrow-pill">
            <span className="live-dot" aria-hidden="true" />
            {HERO_EYEBROW}
          </span>
          <h1 className="hero-title mt-4">{HERO_HEADLINE}</h1>
          <p className="hero-tagline mt-3 flex flex-wrap items-center gap-2.5">
            <span
              className="inline-block h-1.5 w-1.5 rotate-45 bg-emerald-300"
              aria-hidden="true"
            />
            <span>{HERO_TAGLINE}</span>
          </p>
          {children ? <div className="mt-5">{children}</div> : null}
        </div>

        {actions || aside ? (
          <div className="flex shrink-0 flex-col items-start gap-3 lg:items-end">
            {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
            {aside}
          </div>
        ) : null}
      </div>
    </section>
  );
}
