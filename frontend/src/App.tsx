import { lazy, Suspense, useEffect, type ReactNode } from "react";
import { NotAvailableForRole } from "./components/admin/AdminUi";
import { DashboardLayout } from "./components/layout/DashboardLayout";
import { AuthProvider } from "./components/auth/AuthProvider";
import { ProjectProvider } from "./components/project/ProjectProvider";
import { LoadingState } from "./components/ui/States";
import { ToastProvider } from "./components/ui/Toast";
import { useAuth } from "./hooks/useAuth";
import { useNavigation } from "./hooks/useNavigation";
import { useProject } from "./hooks/useProject";
import { LandingPage } from "./pages/Landing";
import { LoginPage } from "./pages/Login";
import { canAccessPage, homePageFor, isSuperAdmin, roleLabel } from "./utils/roles";

/*
 * Code splitting: the landing and sign-in pages stay in the main bundle (the
 * first thing anyone sees); every other screen is its own chunk, loaded on
 * first visit behind an accessible loading state.
 */
const RegisterPage = lazy(() => import("./pages/Register").then((m) => ({ default: m.RegisterPage })));
const ForgotPasswordPage = lazy(() => import("./pages/ForgotPassword").then((m) => ({ default: m.ForgotPasswordPage })));
const ResetPasswordPage = lazy(() => import("./pages/ResetPassword").then((m) => ({ default: m.ResetPasswordPage })));
const AcceptInvitationPage = lazy(() => import("./pages/AcceptInvitation").then((m) => ({ default: m.AcceptInvitationPage })));
const Dashboard = lazy(() => import("./pages/Dashboard").then((m) => ({ default: m.Dashboard })));
const ClientsPage = lazy(() => import("./pages/Clients").then((m) => ({ default: m.ClientsPage })));
const ProjectsPage = lazy(() => import("./pages/Projects").then((m) => ({ default: m.ProjectsPage })));
const AssetsPage = lazy(() => import("./pages/Assets").then((m) => ({ default: m.AssetsPage })));
const AuthorizationsPage = lazy(() => import("./pages/Authorizations").then((m) => ({ default: m.AuthorizationsPage })));
const ScanProfilesPage = lazy(() => import("./pages/ScanProfiles").then((m) => ({ default: m.ScanProfilesPage })));
const ScanJobsPage = lazy(() => import("./pages/ScanJobs").then((m) => ({ default: m.ScanJobsPage })));
const NetworkAssessmentPage = lazy(() => import("./pages/NetworkAssessment").then((m) => ({ default: m.NetworkAssessmentPage })));
const MobileAssessmentPage = lazy(() => import("./pages/MobileAssessment").then((m) => ({ default: m.MobileAssessmentPage })));
const ScannerAssessmentPage = lazy(() => import("./pages/ScannerAssessment").then((m) => ({ default: m.ScannerAssessmentPage })));
const FindingsPage = lazy(() => import("./pages/Findings").then((m) => ({ default: m.FindingsPage })));
const SettingsPage = lazy(() => import("./pages/Settings").then((m) => ({ default: m.SettingsPage })));
const ReportsPage = lazy(() => import("./pages/Reports").then((m) => ({ default: m.ReportsPage })));
const PlaceholderPage = lazy(() => import("./pages/PlaceholderPage").then((m) => ({ default: m.PlaceholderPage })));
const OrganizationProfilePage = lazy(() => import("./pages/OrganizationProfile").then((m) => ({ default: m.OrganizationProfilePage })));
const OrganizationUsersPage = lazy(() => import("./pages/OrganizationUsers").then((m) => ({ default: m.OrganizationUsersPage })));
const AuditActivityPage = lazy(() => import("./pages/AuditActivity").then((m) => ({ default: m.AuditActivityPage })));
const PlatformOverviewPage = lazy(() => import("./pages/PlatformOverview").then((m) => ({ default: m.PlatformOverviewPage })));
const PlatformOrganizationsPage = lazy(() => import("./pages/PlatformOrganizations").then((m) => ({ default: m.PlatformOrganizationsPage })));
const PlatformAuditPage = lazy(() => import("./pages/PlatformAudit").then((m) => ({ default: m.PlatformAuditPage })));
const SystemHealthPage = lazy(() => import("./pages/SystemHealth").then((m) => ({ default: m.SystemHealthPage })));

/** Full-screen fallback for lazily loaded public pages. */
function PublicSuspense({ children }: { children: ReactNode }) {
  return (
    <Suspense fallback={<main className="flex min-h-screen items-center justify-center bg-surface-base"><LoadingState>Loading…</LoadingState></main>}>
      {children}
    </Suspense>
  );
}

/**
 * Route → screen.
 *
 *   #/                       public landing page (signed in or out)
 *   #/login                  sign-in; a signed-in user is sent to their home page
 *   #/forgot-password        public: request a reset link
 *   #/reset-password?token=  public: choose a new password (token leaves the URL at once)
 *   #/accept-invitation?token= public: create an invited account
 *   #/<app page>             the authenticated application; signed-out users see the
 *                            sign-in form and land on the page they asked for afterwards.
 *                            Pages the role may not open show an honest
 *                            "not available for your role" state (utils/roles.ts).
 */
function Shell() {
  const { status, user } = useAuth();
  const { route, currentPage, navigate, navigateTo } = useNavigation();
  const { select: selectProject } = useProject();
  const signedIn = status === "signed-in";
  const role = user?.role ?? null;

  // Signed-in users do not need the login screen.
  useEffect(() => {
    if (signedIn && (route.page === "login" || route.page === "register")) navigateTo({ page: "dashboard" }, { replace: true });
  }, [signedIn, route.page, navigateTo]);

  // A Super Admin has no tenant dashboard: their home is the platform overview.
  useEffect(() => {
    if (signedIn && isSuperAdmin(role) && route.page === "dashboard") navigateTo({ page: homePageFor(role) }, { replace: true });
  }, [signedIn, role, route.page, navigateTo]);

  // One-time-link pages work whether or not someone is signed in, and do not wait for the session check.
  if (route.page === "forgot-password") {
    return <PublicSuspense><ForgotPasswordPage onBack={() => navigate("login")} /></PublicSuspense>;
  }
  if (route.page === "reset-password") {
    return (
      <PublicSuspense>
        <ResetPasswordPage token={route.token} onDropToken={() => navigateTo({ page: "reset-password" }, { replace: true })}
                           onSignIn={() => navigate("login")} onForgotPassword={() => navigate("forgot-password")} />
      </PublicSuspense>
    );
  }
  if (route.page === "accept-invitation") {
    return (
      <PublicSuspense>
        <AcceptInvitationPage token={route.token} onDropToken={() => navigateTo({ page: "accept-invitation" }, { replace: true })}
                              onSignIn={() => navigate("login")} />
      </PublicSuspense>
    );
  }

  if (status === "loading") {
    return (
      <main className="flex min-h-screen items-center justify-center bg-surface-base text-sm text-text-muted">
        <LoadingState>Checking session…</LoadingState>
      </main>
    );
  }

  if (route.page === "home") {
    return <LandingPage signedIn={signedIn} onSignIn={() => navigate("login")} onGetStarted={() => navigate("register")}
                        onEnterApp={() => navigate(homePageFor(role))} />;
  }
  if (route.page === "register" && !signedIn) {
    return (
      <PublicSuspense>
        <RegisterPage onBack={() => navigate("home")} onSignIn={() => navigate("login")}
                      onRegistered={() => navigateTo({ page: "dashboard" }, { replace: true })} />
      </PublicSuspense>
    );
  }
  if (!signedIn) {
    // Covers #/login and every protected page: the hash is kept, so the
    // requested page (e.g. a finding deep link) opens once signed in.
    return <LoginPage onBack={() => navigate("home")} onRegister={() => navigate("register")} onForgotPassword={() => navigate("forgot-password")}
                      onSignedIn={() => { if (route.page === "login") navigateTo({ page: "dashboard" }, { replace: true }); }} />;
  }
  if (route.page === "login" || route.page === "register") return null; // the effect above is redirecting
  if (isSuperAdmin(role) && currentPage === "dashboard") return null; // redirecting to the platform overview

  return (
    <DashboardLayout currentPage={currentPage} onNavigate={navigate}>
      <Suspense fallback={<LoadingState>Loading page…</LoadingState>}>
        {!canAccessPage(role, currentPage) ? (
          <NotAvailableForRole roleName={roleLabel(role)} />
        ) : currentPage === "dashboard" ? (
          <Dashboard onNavigate={navigate} />
        ) : currentPage === "clients" ? (
          // `#/clients/<id>` opens that client's detail drawer.
          <ClientsPage selectedId={route.id ?? null}
                       onSelect={(id) => navigateTo({ page: "clients", id: id ?? undefined }, { replace: true })}
                       onOpenProject={(id) => navigateTo({ page: "projects", id })} />
        ) : currentPage === "projects" ? (
          // `#/projects/<id>` opens that project's detail drawer.
          <ProjectsPage selectedId={route.id ?? null}
                        onSelect={(id) => navigateTo({ page: "projects", id: id ?? undefined }, { replace: true })}
                        onOpenClient={(id) => navigateTo({ page: "clients", id: id || undefined })}
                        onOpenAsset={(projectId, assetId) => { selectProject(projectId); navigateTo({ page: "assets", id: assetId }); }}
                        onOpenAuthorizations={(projectId, authorizationId) => { selectProject(projectId); navigateTo({ page: "authorizations", id: authorizationId }); }}
                        onOpenWorkspace={() => navigate("assets")} />
        ) : currentPage === "assets" ? (
          // `#/assets/<id>` opens that asset's detail drawer within the current project.
          <AssetsPage selectedId={route.id ?? null}
                      onSelect={(id) => navigateTo({ page: "assets", id: id ?? undefined }, { replace: true })}
                      onOpenProjects={() => navigate("projects")}
                      onOpenAuthorization={(id) => navigateTo({ page: "authorizations", id })} />
        ) : currentPage === "authorizations" ? (
          // `#/authorizations/<id>` opens that authorization's drawer within the current project.
          <AuthorizationsPage selectedId={route.id ?? null}
                              onSelect={(id) => navigateTo({ page: "authorizations", id: id ?? undefined }, { replace: true })}
                              onOpenProjects={() => navigate("projects")}
                              onOpenAsset={(id) => navigateTo({ page: "assets", id })} />
        ) : currentPage === "scan-center" ? (
          // `#/scan-center/<profileId>` opens that profile's drawer; a queued job jumps to its history entry.
          <ScanProfilesPage selectedId={route.id ?? null}
                            onSelect={(id) => navigateTo({ page: "scan-center", id: id ?? undefined }, { replace: true })}
                            onOpenProjects={() => navigate("projects")}
                            onJobQueued={(jobId) => navigateTo({ page: "scan-history", id: jobId })} />
        ) : currentPage === "scan-history" ? (
          // `#/scan-history/<jobId>` opens that job's detail drawer within the current project.
          <ScanJobsPage selectedId={route.id ?? null}
                        onSelect={(id) => navigateTo({ page: "scan-history", id: id ?? undefined }, { replace: true })}
                        onOpenProjects={() => navigate("projects")}
                        onOpenAsset={(id) => navigateTo({ page: "assets", id })}
                        onOpenAuthorization={(id) => navigateTo({ page: "authorizations", id })}
                        onOpenFinding={(id) => navigateTo({ page: "vulnerabilities", id })} />
        ) : currentPage === "network-security" ? (
          // `#/network-security/<jobId>` opens that network job's drawer within the current project.
          <NetworkAssessmentPage selectedJobId={route.id ?? null}
                                 onSelectJob={(id) => navigateTo({ page: "network-security", id: id ?? undefined }, { replace: true })}
                                 onOpenProjects={() => navigate("projects")}
                                 onOpenAsset={(id) => (id ? navigateTo({ page: "assets", id }) : navigate("assets"))}
                                 onOpenAuthorization={(id) => navigateTo({ page: "authorizations", id })}
                                 onOpenFinding={(id) => navigateTo({ page: "vulnerabilities", id })}
                                 onOpenFindings={() => navigate("vulnerabilities")} />
        ) : currentPage === "mobile-security" ? (
          // Day 2: `#/mobile-security/<jobId>` opens that mobile job's drawer within the current project.
          <MobileAssessmentPage selectedJobId={route.id ?? null}
                                onSelectJob={(id) => navigateTo({ page: "mobile-security", id: id ?? undefined }, { replace: true })}
                                onOpenProjects={() => navigate("projects")}
                                onOpenAsset={(id) => (id ? navigateTo({ page: "assets", id }) : navigate("assets"))}
                                onOpenAuthorization={(id) => navigateTo({ page: "authorizations", id })}
                                onOpenFinding={(id) => navigateTo({ page: "vulnerabilities", id })} />
        ) : currentPage === "web-security" || currentPage === "api-security" ? (
          // `#/web-security/<jobId>` / `#/api-security/<jobId>` open that job's drawer within the current project.
          <ScannerAssessmentPage page={currentPage} selectedJobId={route.id ?? null}
                                 onSelectJob={(id) => navigateTo({ page: currentPage, id: id ?? undefined }, { replace: true })}
                                 onOpenProjects={() => navigate("projects")}
                                 onOpenAssets={() => navigate("assets")}
                                 onOpenAsset={(id) => navigateTo({ page: "assets", id })}
                                 onOpenAuthorization={(id) => navigateTo({ page: "authorizations", id })}
                                 onOpenFindings={() => navigate("vulnerabilities")} />
        ) : currentPage === "vulnerabilities" ? (
          // `#/vulnerabilities/<id>` opens that finding's detail panel; `?severity=…&cwe_id=…` carries the filters
          // (utils/findingFilters.ts), kept across selection changes so filtered views can be deep-linked.
          <FindingsPage initialFindingId={route.id ?? null} query={route.query ?? ""}
                        onSelect={(id) => navigateTo({ page: "vulnerabilities", id: id ?? undefined, query: route.query }, { replace: true })}
                        onQueryChange={(query) => navigateTo({ page: "vulnerabilities", id: route.id, query: query || undefined }, { replace: true })} />
        ) : currentPage === "settings" ? (
          <SettingsPage />
        ) : currentPage === "reports" ? (
          // Day 25: PDF report for the project selected in the shared context, plus stored report history.
          <ReportsPage onOpenProjects={() => navigate("projects")} />
        ) : currentPage === "organization-profile" ? (
          <OrganizationProfilePage />
        ) : currentPage === "organization-users" ? (
          <OrganizationUsersPage />
        ) : currentPage === "audit-activity" ? (
          <AuditActivityPage />
        ) : currentPage === "platform-overview" ? (
          <PlatformOverviewPage onNavigate={navigate} onOpenOrganization={(id) => navigateTo({ page: "platform-organizations", id })} />
        ) : currentPage === "platform-organizations" ? (
          // `#/platform-organizations/<orgId>` opens that organisation's detail drawer.
          <PlatformOrganizationsPage selectedId={route.id ?? null}
                                     onSelect={(id) => navigateTo({ page: "platform-organizations", id: id ?? undefined }, { replace: true })} />
        ) : currentPage === "platform-audit" ? (
          <PlatformAuditPage />
        ) : currentPage === "system-health" ? (
          <SystemHealthPage />
        ) : (
          <PlaceholderPage page={currentPage} />
        )}
      </Suspense>
    </DashboardLayout>
  );
}

function App() {
  return (
    <ToastProvider>
      <AuthProvider>
        <ProjectProvider>
          <Shell />
        </ProjectProvider>
      </AuthProvider>
    </ToastProvider>
  );
}

export default App;
