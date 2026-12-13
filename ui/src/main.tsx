import React from "react";
import ReactDOM from "react-dom/client";
import "./styles/app.css";
import "./styles/tokens.css";
import "./styles/motion.css";
import "./styles/primitives.css";
import "./styles/shell.css";
import "./styles/torrents.css";
import "./styles/inspector.css";
import App from "./App";

// Register offline-shell Service Worker in web/PWA browser contexts (never inside Desktop IPC shell).
if (
  typeof window !== "undefined" &&
  "serviceWorker" in navigator &&
  !window.__BT_DESKTOP_BRIDGE__
) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("./sw.js").catch(() => undefined);
  });
}

const rootEl = document.getElementById("root");
if (rootEl) {
  ReactDOM.createRoot(rootEl).render(
    <React.StrictMode>
      <App />
    </React.StrictMode>,
  );
}
