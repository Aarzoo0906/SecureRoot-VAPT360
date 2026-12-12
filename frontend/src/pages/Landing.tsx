/**
 * Public landing page at `#/`. Available signed in or out; the CTAs change
 * accordingly (Sign In vs Enter AutoInspect). Reads no API data: everything shown
 * is product description, honest module status from the shared registry
 * mirror, or clearly labelled illustration.
 */
import { useEffect } from "react";
import { LandingFooter } from "../components/landing/LandingFooter";
import { LandingNav } from "../components/landing/LandingNav";
import {
  Experience, FinalCta, Governance, Hero, Intelligence, Marquee, Modules, PlatformOverview, Workflow,
} from "../components/landing/LandingSections";
import { CapabilitiesSection } from "../components/landing/CapabilitiesSection";
import { FrameworksSection } from "../components/landing/FrameworksSection";
import { TopVulnerabilitiesSection } from "../components/landing/TopVulnerabilitiesSection";
import { useRevealOnScroll } from "../hooks/useScrollEffects";

interface LandingPageProps {
  signedIn: boolean;
  onSignIn: () => void;
  /** Self-registration page; the page itself says if sign-up is closed. */
  onGetStarted?: () => void;
  onEnterApp: () => void;
}

const TITLE = "AutoInspect by SecureRoot — See Every Vulnerability. Secure Every Asset.";

export function LandingPage({ signedIn, onSignIn, onGetStarted, onEnterApp }: LandingPageProps) {
  const root = useRevealOnScroll<HTMLDivElement>();
  const primary = signedIn ? onEnterApp : onSignIn;

  useEffect(() => {
    const previous = document.title;
    document.title = TITLE;
    return () => { document.title = previous; };
  }, []);

  const explore = () => document.getElementById("platform")?.scrollIntoView({ block: "start" });

  return (
    <div ref={root} className="min-h-screen bg-surface-base text-text-main">
      <a href="#main-content" className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-lg focus:bg-primary focus:px-3 focus:py-2 focus:text-sm focus:text-white">
        Skip to content
      </a>
      <LandingNav signedIn={signedIn} onSignIn={onSignIn} onGetStarted={onGetStarted ?? onSignIn} onEnterApp={onEnterApp} />
      <main id="main-content">
        <Hero onExplore={explore} onSignIn={primary} signedIn={signedIn} />
        <Marquee />
        <PlatformOverview />
        <Intelligence />
        <CapabilitiesSection />
        <TopVulnerabilitiesSection />
        <Modules />
        <FrameworksSection />
        <Workflow />
        <Governance />
        <Experience onSignIn={primary} signedIn={signedIn} />
        <FinalCta onEnter={primary} signedIn={signedIn} />
      </main>
      <LandingFooter onSignIn={primary} />
    </div>
  );
}
