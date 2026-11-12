import { useEffect } from "react";
import { DashboardLayout } from "./components/layout/DashboardLayout";
import { AuthProvider } from "./components/auth/AuthProvider";
import { ProjectProvider } from "./components/project/ProjectProvider";
import { ToastProvider } from "./components/ui/Toast";
import { useAuth } from "./hooks/useAuth";
import { useNavigation } from "./hooks/useNavigation";
import { useProject } from "./hooks/useProject";
import { AssetsPage } from "./pages/Assets";
import { AuthorizationsPage } from "./pages/Authorizations";
import { ClientsPage } from "./pages/Clients";
import { Dashboard } from "./pages/Dashboard";
import { FindingsPage } from "./pages/Findings";
import { LandingPage } from "./pages/Landing";
import { LoginPage } from "./pages/Login";
import { PlaceholderPage } from "./pages/PlaceholderPage";
import { ProjectsPage } from "./pages/Projects";
import { ScanJobsPage } from "./pages/ScanJobs";
import { ScanProfilesPage } from "./pages/ScanProfiles";

/**
 * Route → screen.
 *
 *   #/              public landing page (signed in or out)
 *   #/login         sign-in; a signed-in user is sent to the dashboard
 *   #/<app page>    the authenticated application; signed-out users see the
 *                   sign-in form and land on the page they asked for afterwards
 */
function Shell() {
  const { status } = useAuth();
  const { route, currentPage, navigate, navigateTo } = useNavigation();
  const { select: selectProject } = useProject();
  const signedIn = status === "signed-in";

  // Signed-in users do not need the login screen.
  useEffect(() => {
    if (signedIn && route.page === "login") navigateTo({ page: "dashboard" }, { replace: true });
  }, [signedIn, route.page, navigateTo]);

  if (status === "loading") {
    return (
      <main className="flex min-h-screen items-center justify-center bg-surface-base text-sm text-text-muted">
        Checking session…
      </main>
    );
  }

  if (route.page === "home") {
    return <LandingPage signedIn={signedIn} onSignIn={() => navigate("login")} onEnterApp={() => navigate("dashboard")} />;
  }
  if (!signedIn) {
    // Covers #/login and every protected page: the hash is kept, so the
    // requested page (e.g. a finding deep link) opens once signed in.
    return <LoginPage onBack={() => navigate("home")} onSignedIn={() => { if (route.page === "login") navigateTo({ page: "dashboard" }, { replace: true }); }} />;
  }
  if (route.page === "login") return null; // the effect above is redirecting

  return (
    <DashboardLayout currentPage={currentPage} onNavigate={navigate}>
      {currentPage === "dashboard" ? (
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
                      onOpenAuthorizations={(projectId, authorizationId) => { selectProject(projectId); navigateTo({ page: "authorizations", id: authorizationId }); }} />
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
                      onOpenAuthorization={(id) => navigateTo({ page: "authorizations", id })} />
      ) : currentPage === "vulnerabilities" ? (
        // `#/vulnerabilities/<id>` opens that finding's detail panel.
        <FindingsPage initialFindingId={route.id ?? null}
                      onSelect={(id) => navigateTo({ page: "vulnerabilities", id: id ?? undefined }, { replace: true })} />
      ) : (
        <PlaceholderPage page={currentPage} />
      )}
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
