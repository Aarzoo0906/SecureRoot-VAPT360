import { DashboardLayout } from "./components/layout/DashboardLayout";
import { useNavigation } from "./hooks/useNavigation";
import { Dashboard } from "./pages/Dashboard";
import { PlaceholderPage } from "./pages/PlaceholderPage";

function App() {
  const { currentPage, navigate } = useNavigation();

  return (
    <DashboardLayout currentPage={currentPage} onNavigate={navigate}>
      {currentPage === "dashboard" ? (
        <Dashboard onNavigate={navigate} />
      ) : (
        <PlaceholderPage page={currentPage} />
      )}
    </DashboardLayout>
  );
}

export default App;
