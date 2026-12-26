import React from "react";
import { createRoot } from "react-dom/client";
import { Theme } from "@radix-ui/themes";
import { LiquiThemeProvider } from "@liqui-design/glass";
import "./styles/tokens.css";
import "./styles/rustGlass.css";
import App from "./App";
import { WorkspaceProvider, useWorkspace } from "./lib/workspaceContext";

function resolveAccentColor(
  accent: string,
): "blue" | "amber" | "crimson" {
  if (accent === "blue") {
    return "blue";
  }
  if (accent === "amber") {
    return "amber";
  }
  return "crimson";
}

const ThemedApp: React.FC = () => {
  const { accent } = useWorkspace();

  return (
    <Theme
      appearance="dark"
      accentColor={resolveAccentColor(accent)}
      grayColor="gray"
      radius="medium"
      scaling="95%"
      panelBackground="translucent"
    >
      <LiquiThemeProvider>
        <App />
      </LiquiThemeProvider>
    </Theme>
  );
};

const rootElement = document.getElementById("root");

if (!rootElement) {
  throw new Error("Root element with id 'root' not found");
}

const root = createRoot(rootElement);

root.render(
  <React.StrictMode>
    <WorkspaceProvider>
      <ThemedApp />
    </WorkspaceProvider>
  </React.StrictMode>,
);