import { lazy, Suspense, useEffect, type ReactNode } from "react";
import { NotAvailableForRole } from "./components/admin/AdminUi";
import { DashboardLayout } from "./components/layout/DashboardLayout";
import { ModuleNotEnabled } from "./components/modules/ModuleNotEnabled";
import { moduleForPage } from "./components/navigation/navigation";
import { moduleGate } from "./utils/modules";
import { AuthProvider } from "./components/auth/AuthProvider";
import { ModulesProvider } from "./components/modules/ModulesProvider";
import { ProjectProvider } from "./components/project/ProjectProvider";
import { ErrorState, LoadingState } from "./components/ui/States";
import { ToastProvider } from "./components/ui/Toast";
import { useAuth } from "./hooks/useAuth";
import { useModules } from "./hooks/useModules";
import { useNavigation } from "./hooks/useNavigation";
import { useProject } from "./hooks/useProject";
import { LandingPage } from "./pages/Landing";
import { LoginPage } from "./pages/Login";
import { canAccessPage, homePageFor, isSuperAdmin, roleLabel } from "./utils/roles";
import { componentDetailTab } from "./utils/sbomInventory";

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
// Optional module "sbom" (2026-11-27): loaded only when its page opens, and only rendered while the module is enabled.
const SbomOverviewPage = lazy(() => import("./pages/SbomOverview").then((m) => ({ default: m.SbomOverviewPage })));
const SbomDocumentsPage = lazy(() => import("./pages/SbomDocuments").then((m) => ({ default: m.SbomDocumentsPage })));
const SbomInventoryPage = lazy(() => import("./pages/SbomInventory").then((m) => ({ default: m.SbomInventoryPage })));
const SbomComponentInventoryPage = lazy(() => import("./pages/SbomComponentInventory").then((m) => ({ default: m.SbomComponentInventoryPage })));
const SbomComponentDetail = lazy(() => import("./components/sbom/SbomComponentDetail").then((m) => ({ default: m.SbomComponentDetail })));
// Phase 2A (2A.4): project-level SBOM vulnerability analysis, mounted only with the "sbom-vulnerabilities" module.
const SbomVulnerabilitiesPage = lazy(() => import("./pages/SbomVulnerabilities").then((m) => ({ default: m.SbomVulnerabilitiesPage })));
const SbomVulnerabilityDetail = lazy(() => import("./components/sbom/SbomVulnerabilityDetail").then((m) => ({ default: m.SbomVulnerabilityDetail })));
// Phase 2B: VEX, mounted only with the "sbom-vex" module; its cards on the detail screens load only then.
// Phase 3: container image scanning, mounted only with the "container-scanning" module.
const ContainerImagesPage = lazy(() => import("./pages/ContainerImages").then((m) => ({ default: m.ContainerImagesPage })));
// Outbound notification channels, mounted only with the "notifications" module (Organisation Admins).
const NotificationChannelsPage = lazy(() => import("./pages/NotificationChannels").then((m) => ({ default: m.NotificationChannelsPage })));
const ContainerRegistriesPage = lazy(() => import("./pages/ContainerRegistries").then((m) => ({ default: m.ContainerRegistriesPage })));
const SbomVexPage = lazy(() => import("./pages/SbomVex").then((m) => ({ default: m.SbomVexPage })));
const VulnerabilityVexCard = lazy(() => import("./components/sbom/SbomVexPanels").then((m) => ({ default: m.VulnerabilityVexCard })));
const ComponentVexCard = lazy(() => import("./components/sbom/SbomVexPanels").then((m) => ({ default: m.ComponentVexCard })));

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
  const { select: selectProject, projectId } = useProject();
  const modules = useModules();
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
  // Optional module of this page (undefined for core pages): see the module gate below.
  const pageModule = moduleForPage(currentPage);

  return (
    <DashboardLayout currentPage={currentPage} onNavigate={navigate}>
      <Suspense fallback={<LoadingState>Loading page…</LoadingState>}>
        {!canAccessPage(role, currentPage) ? (
          <NotAvailableForRole roleName={roleLabel(role)} />
        ) : moduleGate(pageModule, modules.enabled, modules.status) !== "render" ? (
          // A module page renders (and calls its API) only once discovery reports the module enabled.
          // A failed discovery is reported as such, never as "not enabled" (utils/modules.ts moduleGate).
          modules.status === "loading" ? <LoadingState>Checking available modules…</LoadingState>
            : modules.status === "error" ? (
              <ErrorState title="Could not check which modules are enabled"
                          message={`${modules.error ?? "Unable to reach the backend API"}. The module may be enabled; check that the backend is running, then retry.`}
                          onRetry={modules.retry} />
            ) : <ModuleNotEnabled />
        ) : currentPage === "sbom-overview" ? (
          <SbomOverviewPage onOpenProjects={() => navigate("projects")} onOpenDocuments={() => navigate("sbom-documents")}
                            onOpenDocument={(id) => navigateTo({ page: "sbom-documents", id })} />
        ) : currentPage === "sbom-documents" ? (
          // `#/sbom-documents/<id>/<tab>` opens a document on one of its tabs.
          <SbomDocumentsPage selectedId={route.id ?? null} section={route.section}
                             onOpen={(id, tab) => navigateTo({ page: "sbom-documents", id: id ?? undefined, section: id && tab && tab !== "overview" ? tab : undefined }, { replace: !!route.id && !!id })}
                             onOpenProjects={() => navigate("projects")} />
        ) : currentPage === "sbom-inventory" && route.id ? (
          // `#/sbom-inventory/<identity_key>/<section>?<inventory filters>`: one component version (5C.4). The list's
          // filters ride along in the query, so Back and the browser's back button return to the same list page.
          <SbomComponentDetail identityKey={route.id}
                               tab={componentDetailTab(route.section, { vulnerabilities: modules.enabled.has("sbom-vulnerabilities") })}
                               vulnerabilitiesEnabled={modules.enabled.has("sbom-vulnerabilities")}
                               onOpenVulnerability={(vulnId) => navigateTo({ page: "sbom-vulnerabilities", id: vulnId })}
                               vexPanel={modules.enabled.has("sbom-vex") && projectId ? (
                                 <ComponentVexCard projectId={projectId} identityKey={route.id}
                                                   onReview={() => navigateTo({ page: "sbom-vex", query: "tab=review" })} />
                               ) : undefined}
                               onTab={(tab) => navigateTo({ page: "sbom-inventory", id: route.id, section: tab === "overview" ? undefined : tab, query: route.query }, { replace: true })}
                               onBack={() => navigateTo({ page: "sbom-inventory", query: route.query }, { replace: true })}
                               onOpenComponent={(key) => navigateTo({ page: "sbom-inventory", id: key, query: route.query })}
                               onOpenDocument={(id) => navigateTo({ page: "sbom-documents", id, section: "components" })}
                               onOpenProjects={() => navigate("projects")} />
        ) : currentPage === "sbom-inventory" ? (
          // `#/sbom-inventory?q=…&type=…&asset=…` : the project-wide component inventory; filters live in the hash query
          // (utils/sbomInventory.ts validates them) and are mirrored with replaceState. A row opens the detail (pushed).
          <SbomComponentInventoryPage query={route.query ?? ""}
                                      onQueryChange={(query) => navigateTo({ page: "sbom-inventory", query: query || undefined }, { replace: true })}
                                      onOpenProjects={() => navigate("projects")} onOpenDocuments={() => navigate("sbom-documents")}
                                      onOpenComponent={(key) => navigateTo({ page: "sbom-inventory", id: key, query: route.query })} />
        ) : currentPage === "sbom-vulnerabilities" && route.id ? (
          // `#/sbom-vulnerabilities/<vuln_id>`: one vulnerability of the selected project (2A.4); the list query rides along.
          <SbomVulnerabilityDetail vulnId={route.id}
                                   onBack={() => navigateTo({ page: "sbom-vulnerabilities", query: route.query }, { replace: true })}
                                   onOpenComponent={(key) => navigateTo({ page: "sbom-inventory", id: key, section: "vulnerabilities" })}
                                   onOpenFinding={(id) => navigateTo({ page: "vulnerabilities", id })}
                                   onOpenProjects={() => navigate("projects")}
                                   vexPanel={modules.enabled.has("sbom-vex") && projectId ? (
                                     <VulnerabilityVexCard projectId={projectId} vulnId={route.id}
                                                           onReview={() => navigateTo({ page: "sbom-vex", query: `tab=review&q=${encodeURIComponent(route.id!)}` })} />
                                   ) : undefined} />
        ) : currentPage === "sbom-vulnerabilities" ? (
          // `#/sbom-vulnerabilities?project_id=…&q=…&class=…`: filters validated by utils/sbomVulnerabilities.ts, mirrored with replaceState.
          <SbomVulnerabilitiesPage query={route.query ?? ""}
                                   onQueryChange={(query) => navigateTo({ page: "sbom-vulnerabilities", query: query || undefined }, { replace: true })}
                                   onOpenProjects={() => navigate("projects")}
                                   onOpenVulnerability={(vulnId) => navigateTo({ page: "sbom-vulnerabilities", id: vulnId, query: route.query })} />
        ) : currentPage === "sbom-vex" ? (
          // `#/sbom-vex?tab=…&q=…&document=…`: tab and filters validated by utils/sbomVex.ts, mirrored with replaceState.
          <SbomVexPage query={route.query ?? ""}
                       onQueryChange={(query) => navigateTo({ page: "sbom-vex", query: query || undefined }, { replace: true })}
                       onOpenProjects={() => navigate("projects")}
                       onOpenVulnerability={(vulnId) => navigateTo({ page: "sbom-vulnerabilities", id: vulnId })} />
        ) : currentPage === "container-images" ? (
          // `#/container-images/<asset_id>/<tab>`: one image of the selected project (Phase 3).
          <ContainerImagesPage selectedId={route.id ?? null} section={route.section}
                               onOpen={(id, tab) => navigateTo({ page: "container-images", id: id ?? undefined, section: id && tab && tab !== "overview" ? tab : undefined }, { replace: !!route.id && !!id })}
                               onOpenProjects={() => navigate("projects")} onOpenRegistries={() => navigate("container-registries")}
                               onOpenAssets={() => navigate("assets")}
                               onOpenVulnerability={(vulnId) => navigateTo({ page: "sbom-vulnerabilities", id: vulnId })}
                               onOpenDocument={(documentId) => navigateTo({ page: "sbom-documents", id: documentId })} />
        ) : currentPage === "container-registries" ? (
          <ContainerRegistriesPage onOpenImages={() => navigate("container-images")} />
        ) : currentPage === "sbom-components" || currentPage === "sbom-dependencies" ? (
          // `#/sbom-components/<documentId>`: the inventory of one SBOM document.
          <SbomInventoryPage key={currentPage} kind={currentPage === "sbom-components" ? "components" : "dependencies"}
                             documentId={route.id ?? null} onOpenProjects={() => navigate("projects")}
                             onSelectDocument={(id) => navigateTo({ page: currentPage, id: id ?? undefined }, { replace: true })} />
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
        ) : currentPage === "notification-channels" ? (
          <NotificationChannelsPage />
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
          {/* Optional feature modules (2026-11-27): requests nothing until a module ships a page. */}
          <ModulesProvider>
            <Shell />
          </ModulesProvider>
        </ProjectProvider>
      </AuthProvider>
    </ToastProvider>
  );
}

export default App;
