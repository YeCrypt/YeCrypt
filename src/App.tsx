import { HashRouter, Route, Routes } from "react-router";
import { Layout } from "./components/Layout";
import { ArchitecturePage } from "./pages/ArchitecturePage";
import { DecryptPage } from "./pages/DecryptPage";
import { EncryptPage } from "./pages/EncryptPage";
import { HashesPage } from "./pages/HashesPage";
import { InspectorPage } from "./pages/InspectorPage";
import { KeyVaultPage } from "./pages/KeyVaultPage";

export function App() {
  return (
    <HashRouter>
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<EncryptPage />} />
          <Route path="decrypt" element={<DecryptPage />} />
          <Route path="keys" element={<KeyVaultPage />} />
          <Route path="inspect" element={<InspectorPage />} />
          <Route path="hashes" element={<HashesPage />} />
          <Route path="architecture" element={<ArchitecturePage />} />
        </Route>
      </Routes>
    </HashRouter>
  );
}
export default App;
